# vim: tabstop=4 shiftwidth=4 softtabstop=4

# Copyright 2014 IBM Corporation
# Copyright 2015-2019 Lenovo
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


# Ultimately, the design is to handle all the complicated stuff at set
# rather than get tiime.  When something is set on a group, then all
# members of that group are examined  and 'inheritedfrom' attributes
# are pushed.  as expression definned values are iinserted, their
#  dependdentt attributes are added to a private dict to aid in auto
# calculation.  When a name is changed, all attributes are re-evaluated
# on get, should be simple read value *except* for encrypted values,
# which are only decrypted when explicitly requested
# encrypted fields do not support expressions, either as a source or
# destination

# Note on the cryptography.  Default behavior is mostly just to pave the
# way to meaningful security.  Root all potentially sensitive data in
# one key.  That key is in plain sight, so not meaningfully protected
# However, the key can be protected in the following ways:
#   - Passphrase protected (requiring human interaction every restart)
#   - TPM sealing (which would forgo the interactive assuming risk of
#           physical attack on TPM is not a concern)
# This module provides cryptographic convenience functions, largely to be
# used by config.py to protect/unlock configuration as appropriopriate.
# The default behavior provides no meaningful protection, all encrypted
# values are linked to a master key that is stored in the clear.
# meanigful protection comes when the user elects to protect the key
# by passphrase and optionally TPM

#TODO:asyncmerge: compare and resolve more carefully
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
try:
    import anydbm as dbm
except ModuleNotFoundError:
    import dbm
import ast
import asyncio
import base64
from binascii import hexlify
import os
import sys

if __name__ == '__main__':
    path = os.path.dirname(os.path.realpath(__file__))
    path = os.path.realpath(os.path.join(path, '..', '..'))
    if path.startswith('/opt'):
        sys.path.append(path)
import confluent.config.attributes as allattributes
import confluent.config.conf as conf
import confluent.noderange as noderange
import confluent.util
import confluent.tasks as tasks
import confluent.netutil as netutil
import confluent.exceptions as exc
import confluent.log
import copy
import confluent.pwcrypt as crypt
try:
    import cPickle
except ModuleNotFoundError:
    import pickle as cPickle
import errno
import socket
import fnmatch
import hashlib
import hmac as hmac_mod
import json
import msgpack
import operator
import random
import re
import string
import struct
import threading
import time
import traceback
try:
    unicode
except NameError:
    unicode = str
import yaml

_masterkey = None
_masterintegritykey = None
_dirtylock = threading.RLock()
_leaderlock = None
_synclock = threading.RLock()
_rpclock = None
_initlock = None
_followerlocks = {}
_config_areas = ('nodegroups', 'nodes', 'usergroups', 'users')
tracelog = None
# How to stop the service when a client asks for a shutdown. The running
# service registers this, since only it knows how to unwind itself.
_shutdownhook = None
statelessmode = False
_cfgstore = None
_pendingchangesets = {}
_txcount = 0
_hasquorum = True
_ready = False

_attraliases = {
    'bmc': 'hardwaremanagement.manager',
    'bmcuser': 'secret.hardwaremanagementuser',
    'switchuser': 'secret.hardwaremanagementuser',
    'bmcpass': 'secret.hardwaremanagementpassword',
    'switchpass': 'secret.hardwaremanagementpassword',
}
_validroles = ['Administrator', 'Operator', 'Monitor', 'Stub']

membership_callback = None


class ExpressionChecker(string.Formatter):
    def format_field(self, val, format_spec):
        if len(format_spec) > 8:
            raise Exception(f'Format specification {format_spec} exceeds maximum supported length of 8')
        return '1'

    def get_field(self, field_name, args, kwargs):
        return field_name, field_name

    def get_value(self, first, args, kwargs):
        return 1

def attrib_supports_expression(attrib):
    if not isinstance(attrib, str):
        attrib = attrib.decode('utf8')
    attrib = _attraliases.get(attrib, attrib)
    if attrib.startswith('secret.') or attrib.startswith('crypted.') or attrib.startswith('custom.nodesecret.'):
        return False
    return True


def set_shutdown_hook(hook):
    """Register how the running service should be asked to stop."""
    global _shutdownhook
    _shutdownhook = hook


def _mkpath(pathname):
    try:
        os.makedirs(pathname)
    except OSError as e:
        if e.errno == errno.EEXIST and os.path.isdir(pathname):
            pass
        else:
            raise


def _count_freeindexes(freeindexes):
    count = 0
    for idx in freeindexes:
        if isinstance(idx, list):
            for subidx in range(idx[0], idx[1] + 1):
                count += 1
        else:
            count += 1
    return count

def _is_free_index(freeindexes, idx):
    for freeidx in freeindexes:
        if isinstance(freeidx, list):
            if freeidx[0] <= idx <= freeidx[1]:
                return True
        else:
            if freeidx == idx:
                return True
    return False

def _remove_free_index(freeindexes, idx):
    for i, freeidx in enumerate(freeindexes):
        if isinstance(freeidx, list):
            if freeidx[0] <= idx <= freeidx[1]:
                if freeidx[0] == freeidx[1]:
                    del freeindexes[i]
                elif freeidx[0] == idx:
                    freeindexes[i][0] += 1
                elif freeidx[1] == idx:
                    freeindexes[i][1] -= 1
                else:
                    freeindexes.insert(i + 1, [idx + 1, freeidx[1]])
                    freeindexes[i][1] = idx - 1
                return
        else:
            if freeidx == idx:
                del freeindexes[i]
                return

def _derive_keys(password, salt):
    #implement our specific combination of pbkdf2 transforms to get at
    #key.  We bump the iterations up because we can afford to
    #TODO: WORKERPOOL PBKDF2 is expensive
    if not isinstance(password, bytes):
        password = password.encode('utf-8')
    tmpkey = hashlib.pbkdf2_hmac('sha256', password, salt, 50000, dklen=32)
    finalkey = hashlib.pbkdf2_hmac('sha256', tmpkey, salt, 50000, dklen=32)
    return finalkey[:16], finalkey[16:]


def _get_protected_key(keydict, password, paramname):
    if password and 'unencryptedvalue' in keydict:
        set_global(paramname, _format_key(
            keydict['unencryptedvalue'],
            password=password))
    if 'unencryptedvalue' in keydict:
        return keydict['unencryptedvalue']
    # TODO(jbjohnso): check for TPM sealing
    if 'passphraseprotected' in keydict:
        if password is None:
            raise exc.LockedCredentials("Passphrase protected secret requires password")
        pp = keydict['passphraseprotected']
        salt = pp[0]
        privkey, integkey = _derive_keys(password, salt)
        return decrypt_value(pp[1:], key=privkey, integritykey=integkey)
    else:
        raise exc.LockedCredentials("No available decryption key")


def _parse_key(keydata, password=None):
    if keydata.startswith('*unencrypted:'):
        return base64.b64decode(keydata[13:])
    elif password:
        cryptbits = [base64.b64decode(x)
                                 for x in keydata.split('!')]
        salt, iv, crypt, hmac = cryptbits[:4]
        privkey, integkey = _derive_keys(password, salt)
        if len(cryptbits) > 4:
            integkey = None
        return decrypt_value(cryptbits[1:], privkey, integkey)
    raise(exc.LockedCredentials(
        "Passphrase protected secret requires password"))


def _format_key(key, password=None):
    if password is not None:
        salt = os.urandom(32)
        privkey, integkey = _derive_keys(password, salt)
        cval = crypt_value(key, key=privkey) # , integritykey=integkey)
        return {"passphraseprotected": (salt,) + cval}
    else:
        return {"unencryptedvalue": key}


async def _do_notifier(cfg, watcher, callback):
    try:
        cbres = callback(nodeattribs=watcher['nodeattrs'], configmanager=cfg)
        if cbres is not None:
            await cbres
    except Exception:
        logException()



async def _rpc_master_del_usergroup(tenant, name):
    await ConfigManager(tenant).del_usergroup(name)


def _rpc_del_usergroup(tenant, name):
    ConfigManager(tenant)._true_del_usergroup(name)



async def _rpc_master_set_usergroup(tenant, name, attributemap):
    await ConfigManager(tenant).set_usergroup(name, attributemap)


def _rpc_set_usergroup(tenant, name, attributemap):
    ConfigManager(tenant)._true_set_usergroup(name, attributemap)


async def _rpc_master_set_user(tenant, name, attributemap):
    await ConfigManager(tenant).set_user(name, attributemap)


def _rpc_set_user(tenant, name, attributemap):
    ConfigManager(tenant)._true_set_user(name, attributemap)


async def _rpc_master_set_node_attributes(tenant, attribmap, autocreate):
    await ConfigManager(tenant).set_node_attributes(attribmap, autocreate)


async def _rpc_master_rename_nodes(tenant, renamemap):
    await ConfigManager(tenant).rename_nodes(renamemap)


async def _rpc_master_rename_nodegroups(tenant, renamemap):
    await ConfigManager(tenant).rename_nodegroups(renamemap)


async def _rpc_master_clear_node_attributes(tenant, nodes, attributes):
    warnings = []
    await ConfigManager(tenant).clear_node_attributes(nodes, attributes, warnings)
    return warnings


def _rpc_clear_node_attributes(tenant, nodes, attributes):  # master has to do the warnings
    ConfigManager(tenant)._true_clear_node_attributes(nodes, attributes)


async def _rpc_master_set_group_attributes(tenant, attribmap, autocreate):
    await ConfigManager(tenant).set_group_attributes(attribmap, autocreate)


async def _rpc_master_clear_group_attributes(tenant, groups, attributes):
    await ConfigManager(tenant).clear_group_attributes(groups, attributes)


def _rpc_clear_group_attributes(tenant, groups, attributes):
    ConfigManager(tenant)._true_clear_group_attributes(groups, attributes)


async def _rpc_master_del_user(tenant, name):
    await ConfigManager(tenant).del_user(name)


def _rpc_del_user(tenant, name):
    ConfigManager(tenant)._true_del_user(name)


async def _rpc_master_create_user(tenant, *args):
    await ConfigManager(tenant).create_user(*args)


async def _rpc_master_create_usergroup(tenant, *args):
    await ConfigManager(tenant).create_usergroup(*args)


def _rpc_create_user(tenant, *args):
    ConfigManager(tenant)._true_create_user(*args)


def _rpc_create_usergroup(tenant, *args):
    ConfigManager(tenant)._true_create_usergroup(*args)


async def _rpc_master_del_groups(tenant, groups):
    await ConfigManager(tenant).del_groups(groups)

def _rpc_del_groups(tenant, groups):
    ConfigManager(tenant)._true_del_groups(groups)


async def _rpc_master_del_nodes(tenant, nodes):
    await ConfigManager(tenant).del_nodes(nodes)


async def _rpc_del_nodes(tenant, nodes):
    await ConfigManager(tenant)._true_del_nodes(nodes)


def _rpc_set_node_attributes(tenant, attribmap, autocreate):
    ConfigManager(tenant)._true_set_node_attributes(attribmap, autocreate)


def _rpc_rename_nodes(tenant, renamemap):
    ConfigManager(tenant)._true_rename_nodes(renamemap)


def _rpc_rename_nodegroups(tenant, renamemap):
    ConfigManager(tenant)._true_rename_groups(renamemap)


def _rpc_set_group_attributes(tenant, attribmap, autocreate):
    ConfigManager(tenant)._true_set_group_attributes(attribmap, autocreate)


def check_quorum():
    if isinstance(cfgleader, bool):
        raise exc.DegradedCollective()
    if (not cfgleader) and (not has_quorum()):
        # the leader counts in addition to registered streams
        raise exc.DegradedCollective()
    if cfgleader and not _hasquorum:
        raise exc.DegradedCollective()


async def exec_on_leader(function, *args):
    if isinstance(cfgleader, bool):
        raise exc.DegradedCollective()
    xid = confluent.util.stringify(base64.b64encode(os.urandom(8)))
    while xid in _pendingchangesets:
        xid = confluent.util.stringify(base64.b64encode(os.urandom(8)))
    cloop = asyncio.get_running_loop()
    _pendingchangesets[xid] = cloop.create_future()  # future instead of event
    rpcpayload = msgpack.packb({'function': function, 'args': args,
                                'xid': xid}, use_bin_type=False)
    rpclen = len(rpcpayload)
    cfgleader[1].write(struct.pack('!Q', rpclen))
    cfgleader[1].write(rpcpayload)
    await cfgleader[1].drain()
    retv = await _pendingchangesets[xid]
    del _pendingchangesets[xid]
    return retv


async def exec_on_followers(fnname, *args):
    # Check health of collective prior to attempting
    await asyncio.gather(*[_push_rpc(cfgstreams[s]['stream'], b'') for s in cfgstreams])
    if not has_quorum():
        # the leader counts in addition to registered streams
        raise exc.DegradedCollective()
    await exec_on_followers_unconditional(fnname, *args)


async def exec_on_followers_unconditional(fnname, *args):
    global _txcount
    _txcount += 1
    payload = msgpack.packb({'function': fnname, 'args': args,
                             'txcount': _txcount}, use_bin_type=False)
    await asyncio.gather(
        *[_push_rpc(cfgstreams[s]['stream'], payload) for s in cfgstreams])


def logException():
    global tracelog
    if tracelog is None:
        tracelog = confluent.log.Logger('trace')
    tracelog.log(traceback.format_exc(),
                 ltype=confluent.log.DataTypes.event,
                 event=confluent.log.Events.stacktrace)


async def _do_add_watcher(watcher, added, configmanager, renamed=()):
    try:
        watched = watcher(added=added, deleting=(), renamed=renamed, configmanager=configmanager)
        if watched is None:
            return
        await watched
    except Exception:
        logException()


def init_masterkey(password=None, autogen=True):
    global _masterkey
    global _masterintegritykey
    cfgn = get_global('master_privacy_key')

    if cfgn:
        _masterkey = _get_protected_key(cfgn, password, 'master_privacy_key')
    elif autogen:
        _masterkey = os.urandom(32)
        set_global('master_privacy_key', _format_key(
            _masterkey,
            password=password))
    cfgn = get_global('master_integrity_key')
    if cfgn:
        _masterintegritykey = _get_protected_key(cfgn, password,
                                                 'master_integrity_key')
    #elif autogen:
    #    _masterintegritykey = os.urandom(64)
    #    set_global('master_integrity_key', _format_key(
    #        _masterintegritykey,
    #        password=password))


async def _push_rpc(stream, payload, streamhandler=None):
    global _rpclock
    if _rpclock is None:
        _rpclock = asyncio.Lock()
    async with _rpclock:
        try:
            stream[1].write(struct.pack('!Q', len(payload)))
            if len(payload):
                stream[1].write(payload)
            await stream[1].drain()
            if streamhandler:
                streamhandler.keepalive = confluent.util.monotonic_time() + 20
            return True
        except Exception:
            logException()
            try:
                del cfgstreams[stream]
            except KeyError:
                pass
            if membership_callback:
                membership_callback()
            try:
                stream[1].close()
                await stream[1].wait_closed()
            except Exception:
                pass


def decrypt_value(cryptvalue,
                  key=None,
                  integritykey=None):
    # for future reference, if cryptvalue len == 3, then cbc+hmac, 4 includes version
    iv, cipherdata, hmac = cryptvalue[:3]
    if key is None and integritykey is None:
        if _masterkey is None:
            init_masterkey(autogen=False)
        key = _masterkey
        integritykey = _masterintegritykey
    if len(cryptvalue) == 3:
        check_hmac = hmac_mod.new(integritykey, cipherdata, hashlib.sha256).digest()
        if hmac != check_hmac:
            check_hmac = hmac_mod.new(integritykey, cipherdata + iv, hashlib.sha256).digest()
        if hmac != check_hmac:
            raise Exception("bad HMAC value on crypted value")
        decrypter = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
        value = decrypter.update(cipherdata) + decrypter.finalize()
        padsize = bytearray(value)[-1]
        pad = value[-padsize:]
        # Note that I cannot grasp what could be done with a subliminal
        # channel in padding in this case, but check the padding anyway
        for padbyte in bytearray(pad):
            if padbyte != padsize:
                raise Exception("bad padding in encrypted value")
        return value[0:-padsize]
    else:
        decrypter = Cipher(algorithms.AES(key), modes.GCM(iv, hmac), backend=default_backend()).decryptor()
        value = decrypter.update(cipherdata) + decrypter.finalize()
        return value


def fixup_attribute(attrname, attrval):
    # Normalize some data, for example strings and numbers to bool
    attrname = _get_valid_attrname(attrname)
    if attrname not in allattributes.node:  # no fixup possible
        return attrval
    if 'type' in allattributes.node[attrname] and not isinstance(attrval, allattributes.node[attrname]['type']):
        if (allattributes.node[attrname]['type'] == bool and
                (isinstance(attrval, str) or isinstance(attrval, unicode))):
            return attrval.lower() in ('true', '1', 'y', 'yes', 'enable', 'enabled')
    return attrval


def attribute_is_invalid(attrname, attrval):
    if attrname.startswith('custom.'):
        # No type checking or name checking is provided for custom,
        # it's not possible
        return False
    attrname = _get_valid_attrname(attrname)
    if attrname not in allattributes.node:
        # Otherwise, it must be in the allattributes key list
        return True
    if 'type' in allattributes.node[attrname]:
        if not isinstance(attrval, allattributes.node[attrname]['type']):
            # it is valid if it is {'value': actualvalue}
            if (isinstance(attrval, dict) and 'value' in attrval and
                    isinstance(attrval['value'],
                               allattributes.node[attrname]['type'])):
                return False
            # provide type checking for attributes with a specific type
            return True
    return False


def validate_attribute_value(attrname, attrval, owner):
    # Apply any format validator declared for the attribute in the
    # attribute schema, raising ValueError for a malformed value.
    # Expression values are deferred and not evaluated here.
    validator = allattributes.node.get(
        _get_valid_attrname(attrname), {}).get('validate')
    if not validator:
        return
    if isinstance(attrval, dict):
        if 'expression' in attrval:
            return
        attrval = attrval.get('value', None)
    if not attrval or not isinstance(attrval, str):
        return
    try:
        validator(attrval)
    except ValueError as e:
        raise ValueError('{0} on {1}: {2}'.format(attrname, owner, e))


def _get_valid_attrname(attrname):
    if attrname.startswith('net.') or attrname.startswith('power.'):
        # For net.* attribtues, split on the dots and put back together
        # longer term we might want a generic approach, but
        # right now it's just net. attributes
        netattrparts = attrname.split('.')
        attrname = netattrparts[0] + '.' + netattrparts[-1]
    return attrname


def grub_hashcrypt_value(value):
    salt = os.urandom(64)
    algo = 'sha512'
    rounds = 10000
    if not isinstance(value, bytes):
        value = value.encode('utf8')
    crypted = hexlify(hashlib.pbkdf2_hmac(algo, value, salt, rounds))
    crypted = crypted.upper()
    salt = hexlify(salt).upper()
    if not isinstance(salt, str):
        salt = salt.decode('utf8')
    if not isinstance(crypted, str):
        crypted = crypted.decode('utf8')
    ret = 'grub.pbkdf2.{0}.{1}.{2}.{3}'.format(algo, rounds, salt, crypted)
    return ret


def hashcrypt_value(value):
    salt = confluent.util.stringify(base64.b64encode(os.urandom(12),
                                    altchars=b'./'))
    salt = '$6${0}'.format(salt)
    return crypt.crypt(value, salt)


def crypt_value(value,
                key=None,
                integritykey=None):
    # encrypt given value
    # PKCS7 is the padding scheme to employ, if no padded needed, pad with 16
    # check HMAC prior to attempting decrypt
    hmac = None
    if key is None:
        if _masterkey is None:
            init_masterkey()
        key = _masterkey
    iv = os.urandom(12)
    crypter = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend()).encryptor()
    if not isinstance(value, bytes):
        value = value.encode('utf-8')
    cryptval = crypter.update(value) + crypter.finalize()
    hmac = crypter.tag
    return iv, cryptval, hmac, b'\x02'


def _load_dict_from_dbm(dpath, tdb):
    try:
        dbe = dbm.open(tdb, 'r')
        currdict = _cfgstore
        for elem in dpath:
            elem = confluent.util.stringify(elem)
            if elem not in currdict:
                currdict[elem] = {}
            currdict = currdict[elem]
        # Pickle is used as the first choice. It is a local self-owned file
        # and thus not a significant security risk
        try:
            for tk in dbe.keys():
                tks = confluent.util.stringify(tk)
                currdict[tks] = cPickle.loads(dbe[tk]) # nosec
        except AttributeError:
            tk = dbe.firstkey()
            while tk is not None:
                tks = confluent.util.stringify(tk)
                currdict[tks] = cPickle.loads(dbe[tk]) # nosec
                tk = dbe.nextkey(tk)
    except dbm.error:
        if os.path.exists(tdb):
            raise
        return


def is_tenant(tenant):
    try:
        return tenant in _cfgstore['tenant']
    except KeyError:
        return False


def get_global(globalname):
    """Get a global variable


    :param globalname: The global parameter name to read
    """
    if _cfgstore is None:
        init()
    try:
        return _cfgstore['globals'][globalname]
    except KeyError:
        return None


def set_global(globalname, value, sync=True):
    """Set a global variable.

    Globals should be rarely ever used.  Almost everything should be under a
    tenant scope.  Some things like master key and socket numbers/paths can be
    reasonably considered global in nature.

    :param globalname:  The global parameter name to store
    :param value: The value to set the global parameter to.
    """
    if _cfgstore is None:
        init(not sync)
    globalname = confluent.util.stringify(globalname)
    with _dirtylock:
        if 'dirtyglobals' not in _cfgstore:
            _cfgstore['dirtyglobals'] = set()
        _cfgstore['dirtyglobals'].add(globalname)
    if 'globals' not in _cfgstore:
        _cfgstore['globals'] = {globalname: value}
    else:
        _cfgstore['globals'][globalname] = value
    if sync:
        ConfigManager._bg_sync_to_file()

mycachedname = [None, 0]
def get_myname():
    if mycachedname[1] > time.time() - 15:
        return mycachedname[0]
    try:
        with open('/etc/confluent/cfg/myname', 'r') as f:
            mycachedname[0] = f.read().strip()
            mycachedname[1] = time.time()
            return mycachedname[0]
    except IOError:
        myname = socket.gethostname().split('.')[0]
        with open('/etc/confluent/cfg/myname', 'w') as f:
            f.write(myname)
        mycachedname[0] = myname
        mycachedname[1] = time.time()
        return myname

def has_quorum():
    # Count active collective members, ignoring non-voting members
    # non-voting members are considered equally privileged/trusted as voting members for database
    # and request forwarding, # just not considered to be important when assessing the current health of availability
    voters = 0
    for follower in cfgstreams:
        if cfgstreams[follower].get('role', None) != 'nonvoting':
            voters += 1
    iam = get_collective_member(get_myname())
    myrole = None
    if iam:
        myrole = iam.get('role', None)
    if myrole != 'nonvoting':
        voters += 1
    allvoters = 0
    for ghost in list_collective():
        if get_collective_member(ghost).get('role', None) != 'nonvoting':
            allvoters += 1
    return voters > allvoters // 2
    
cfgstreams = {}
async def relay_slaved_requests(name, listener):
    global cfgleader
    global _hasquorum
    if name not in _followerlocks:
        _followerlocks[name] = asyncio.Lock()
    meminfo = get_collective_member(name)
    async with _followerlocks[name]:
        try:
            await stop_following()
            if name in cfgstreams:
                try:
                    cfgstreams[name]['stream'].close()
                except Exception:
                    pass
                del cfgstreams[name]
                if membership_callback:
                    membership_callback()
            cfgstreams[name] = {'stream': listener, 'role': meminfo.get('role', None)}
            lh = StreamHandler(listener)
            _hasquorum = has_quorum()
            _newquorum = None
            while _hasquorum != _newquorum:
                if _newquorum is not None:
                    _hasquorum = _newquorum
                payload = msgpack.packb({'quorum': _hasquorum}, use_bin_type=False)
                await asyncio.gather(*[_push_rpc(cfgstreams[s]['stream'], payload) for s in cfgstreams])
                _newquorum = has_quorum()
            _hasquorum = _newquorum
            if _hasquorum and _pending_collective_updates:
                await apply_pending_collective_updates()
            msg = await lh.get_next_msg()
            while msg:
                if name not in cfgstreams:
                    raise Exception("Unexpected loss of node in followers: " + name)
                sz = struct.unpack('!Q', msg)[0]
                if sz == 0:
                    await _push_rpc(listener, b'', lh)
                else:
                    rpc = b''
                    while len(rpc) < sz:
                        nrpc = await listener[0].read(sz - len(rpc))
                        if not nrpc:
                            raise Exception('Truncated client error')
                        rpc += nrpc
                    rpc = msgpack.unpackb(rpc, raw=False)
                    exc = None
                    if not (rpc['function'].startswith('_rpc_') or rpc['function'].endswith('_collective_member')):
                        raise Exception('Unsupported function {0} called'.format(rpc['function']))
                    retv = None
                    try:
                        retv = globals()[rpc['function']](*rpc['args'])
                        if asyncio.iscoroutine(retv):
                            retv = await retv
                    except ValueError as ve:
                        exc = ['ValueError', str(ve)]
                    except Exception as e:
                        logException()
                        exc = ['Exception', str(e)]
                    if 'xid' in rpc:
                        res = await _push_rpc(listener,
                                              msgpack.packb({'xid': rpc['xid'],
                                              'exc': exc, 'ret': retv}, use_bin_type=False), lh)
                        if not res:
                            break
                try:
                    msg = await lh.get_next_msg()
                except Exception:
                    msg = None
        except Exception:
            # unexpected loss or misbehavior of the follower ends the relay
            logException()
        finally:
            try:
                listener.close()
            except Exception:
                pass
            try:
                del cfgstreams[name]
            except KeyError:
                pass  # May have already been closed/deleted...
            if cfgstreams:
                _hasquorum = has_quorum()
                payload = msgpack.packb({'quorum': _hasquorum}, use_bin_type=False)
                await asyncio.gather(
                    *[_push_rpc(cfgstreams[s]['stream'], payload) for s in cfgstreams])
            if membership_callback:
                membership_callback()
        if not cfgstreams and not cfgleader:  # last one out, set cfgleader to boolean to mark dead collective
            await stop_following(True)
            return False
        return True

lastheartbeat = None
async def check_leader():
    await _push_rpc(cfgleader, b'')
    tries = 0
    while tries < 30:
        await asyncio.sleep(0.1)
        tries += 1
        if lastheartbeat and lastheartbeat > (confluent.util.monotonic_time() - 3):
            return True
    raise Exception("Leader has disappeared")

class StreamHandler(object):
    def __init__(self, sock):
        self.sock = sock
        self.keepalive = confluent.util.monotonic_time() + 20
        self.expiry = self.keepalive + 40

    async def get_next_msg(self):
        while True:
            try:
                msg = await asyncio.wait_for(self.sock[0].read(8), timeout=self.keepalive - confluent.util.monotonic_time())
                if msg:
                    self.expiry = confluent.util.monotonic_time() + 60
                    # Receiving a message doesn't reset the peer's expiry, so don't delay the keepalive
                    # self.keepalive = confluent.util.monotonic_time() + 20
                    return msg
                else:
                    return None
            except asyncio.exceptions.TimeoutError:
                if confluent.util.monotonic_time() > self.expiry:
                    return None
                if confluent.util.monotonic_time() >= self.keepalive:
                    res = await _push_rpc(self.sock, b'', self)  # nulls are a keepalive
                    if not res:
                        return None
            except Exception as e:
                print(repr(e))
                return None


    def close(self):
        self.sock = None


async def stop_following(replacement=None):
    global _leaderlock
    if _leaderlock is None:
        _leaderlock = asyncio.Lock()
    async with _leaderlock:
        global cfgleader
        if cfgleader and not isinstance(cfgleader, bool):
            try:
                cfgleader[1].close()
                await cfgleader[1].wait_closed()
            except Exception as e:
                print(repr(e))
                pass
        cfgleader = replacement

async def stop_leading(newleader=None):
    rpcpayload = None
    if newleader is not None:
        rpcpayload = msgpack.packb({'newleader': newleader}, use_bin_type=False)
    for stream in list(cfgstreams):
        try:
            if rpcpayload is not None:
                await _push_rpc(cfgstreams[stream]['stream'], rpcpayload)
            cfgstreams[stream]['stream'].close()
        except Exception:
            pass
        try:
            del cfgstreams[stream]
        except KeyError:
            pass  # may have already been deleted..
        if membership_callback:
            membership_callback()


_oldcfgstore = None
_oldtxcount = 0


def config_is_ready():
    return _ready

def rollback_clear():
    global _cfgstore
    global _txcount
    global _oldcfgstore
    global _oldtxcount
    _txcount = _oldtxcount
    _cfgstore = _oldcfgstore
    _oldtxcount = 0
    _oldcfgstore = None
    ConfigManager.wait_for_sync(True)


async def clear_configuration():
    global _cfgstore
    global _txcount
    global _oldcfgstore
    global _oldtxcount
    global _ready
    _ready = False
    await stop_leading()
    await stop_following()
    _oldcfgstore = _cfgstore
    _oldtxcount = _txcount
    _cfgstore = {}
    _txcount = 0

def commit_clear():
    global _oldtxcount
    global _oldcfgstore
    global _ready
    # first, copy over old non-key globals, as those are
    # currently defined as local to each collective member
    # currently just 'autosense' which is intended to be active
    # per collective member
    for globvar in _oldcfgstore.get('globals', ()):
        if globvar.endswith('_key') or globvar == 'confluent_uuid':
            continue
        _cfgstore['globals'][globvar] = _oldcfgstore['globals'][globvar]
    _oldcfgstore = None
    _oldtxcount = 0
    with _synclock:
        todelete = ('transactioncount', 'globals', 'collective') + _config_areas
        for cfg in todelete:
            try:
                os.remove(os.path.join(ConfigManager._cfgdir, cfg))
            except OSError:
                pass
    ConfigManager.wait_for_sync(True)
    ConfigManager._bg_sync_to_file()
    _ready = True

cfgleader = None

killswitch = None


async def follow_channel(channel):
    global _txcount
    global _hasquorum
    global lastheartbeat
    global killswitch
    try:
        await stop_leading()
        await stop_following(channel)
        lh = StreamHandler(channel)
        # TODO: add killswitch mechanism. stop_following closes the writer, but
        # that seems to have no impact on the reader, causing a senseless delay
        # to timeout.
        # to trigger this, kill the leader and immediately run 'collective show'
        # on a follower
        msg = await lh.get_next_msg()
        while msg:
            msg, rpc = msg[:8], msg[8:]
            sz = struct.unpack('!Q', msg)[0]
            if sz == 0:
                lastheartbeat = confluent.util.monotonic_time()
            else:
                while len(rpc) < sz:
                    nrpc = await channel[0].read(sz - len(rpc))
                    if not nrpc:
                        raise Exception('Truncated message error')
                    rpc += nrpc
                rpc = msgpack.unpackb(rpc, raw=False)
                if 'txcount' in rpc:
                    _txcount = rpc['txcount']
                if 'newleader' in rpc:
                    return rpc
                if 'function' in rpc:
                    if not (rpc['function'].startswith('_true') or rpc['function'].startswith('_rpc')):
                        raise Exception("Received unsupported function call: {0}".format(rpc['function']))
                    try:
                        retv = globals()[rpc['function']](*rpc['args'])
                        if asyncio.iscoroutine(retv):
                            retv = await retv
                    except Exception as e:
                        print(repr(e))
                if 'xid' in rpc and rpc['xid']:
                    if rpc.get('exc', None):
                        exctype, excstr = rpc['exc']
                        if exctype == 'ValueError':
                            exc = ValueError(excstr)
                        else:
                            exc = Exception(excstr)
                        _pendingchangesets[rpc['xid']].set_exception(exc)
                    else:
                        _pendingchangesets[rpc['xid']].set_result(rpc.get('ret', None))
                if 'quorum' in rpc:
                    _hasquorum = rpc['quorum']
                res = await _push_rpc(channel, b'', lh)  # use null as ACK
                if not res:
                    break
            msg = await lh.get_next_msg()
    finally:
        # mark the connection as broken
        if cfgstreams:
            await stop_following(None)
        else:
            await stop_following(True)
    return {}


async def add_collective_member(name, address, fingerprint, role=None):
    if cfgleader:
        return await exec_on_leader('add_collective_member', name, address, fingerprint, role)
    if cfgstreams:
        await exec_on_followers('_true_add_collective_member', name, address, fingerprint, True, role)
    _true_add_collective_member(name, address, fingerprint, role=role)

async def del_collective_member(name):
    if cfgleader and not isinstance(cfgleader, bool):
        return await exec_on_leader('del_collective_member', name)
    if cfgstreams:
        await exec_on_followers_unconditional('_true_del_collective_member', name)
    _true_del_collective_member(name)
    if cfgstreams:
        _hasquorum = has_quorum()
        payload = msgpack.packb({'quorum': _hasquorum}, use_bin_type=False)
        # Check health of collective prior to attempting
        await asyncio.gather(*[_push_rpc(cfgstreams[s]['stream'], payload) for s in cfgstreams])

def _true_del_collective_member(name, sync=True):
    global cfgleader
    name = confluent.util.stringify(name)
    if _cfgstore is None:
        return
    if 'collective' not in _cfgstore:
        return
    if name not in _cfgstore['collective']:
        return
    del _cfgstore['collective'][name]
    with _dirtylock:
        if 'collectivedirty' not in _cfgstore:
            _cfgstore['collectivedirty'] = set([])
        _cfgstore['collectivedirty'].add(name)
    if len(_cfgstore['collective']) < 2:
        del _cfgstore['collective']
        cfgleader = None
    if sync:
        ConfigManager._bg_sync_to_file()


_pending_collective_updates = {}


async def update_collective_address(name, address):
    fprint = _cfgstore['collective'][name]['fingerprint']
    oldaddress = _cfgstore['collective'][name]['address']
    if oldaddress == address:
        return
    try:
        check_quorum()
        await add_collective_member(name, address, fprint)
    except exc.DegradedCollective:
        _pending_collective_updates[name] = address


async def apply_pending_collective_updates():
    for name in list(_pending_collective_updates):
        fprint = _cfgstore['collective'][name]['fingerprint']
        address = _pending_collective_updates[name]
        await add_collective_member(name, address, fprint)
        del _pending_collective_updates[name]


def _true_add_collective_member(name, address, fingerprint, sync=True, role=None):
    name = confluent.util.stringify(name)
    if _cfgstore is None:
        init(not sync)  # use not sync to avoid read from disk
    if 'collective' not in _cfgstore:
        _cfgstore['collective'] = {}
    _cfgstore['collective'][name] = {'name': name, 'address': address,
                                     'fingerprint': fingerprint}
    if role:
        _cfgstore['collective'][name]['role'] = role
    with _dirtylock:
        if 'collectivedirty' not in _cfgstore:
            _cfgstore['collectivedirty'] = set([])
        _cfgstore['collectivedirty'].add(name)
    if sync:
        ConfigManager._bg_sync_to_file()

def list_collective():
    if _cfgstore is None:
        init()
    return iter(_cfgstore.get('collective', ()))

def get_collective_member(name):
    if _cfgstore is None:
        init()
    return _cfgstore.get('collective', {}).get(name, None)


async def get_collective_member_by_address(address):
    if _cfgstore is None:
        init()
    for name in _cfgstore.get('collective', {}):
        currdrone = _cfgstore['collective'][name]
        if await netutil.addresses_match(address, currdrone['address']):
            return currdrone


def _mark_dirtykey(category, key, tenant=None):
    key = confluent.util.stringify(key)
    with _dirtylock:
        if 'dirtykeys' not in _cfgstore:
            _cfgstore['dirtykeys'] = {}
        if tenant not in _cfgstore['dirtykeys']:
            _cfgstore['dirtykeys'][tenant] = {}
        if category not in _cfgstore['dirtykeys'][tenant]:
            _cfgstore['dirtykeys'][tenant][category] = set()
        _cfgstore['dirtykeys'][tenant][category].add(key)


def _generate_new_id():
    # generate a random id outside the usual ranges used for normal users in
    # /etc/passwd.  Leave an equivalent amount of space near the end disused,
    # just in case
    uid = str(confluent.util.securerandomnumber(65537, 4294901759))
    if 'idmap' not in _cfgstore['main']:
        return uid
    while uid in _cfgstore['main']['idmap']:
        uid = str(confluent.util.securerandomnumber(65537, 4294901759))
    return uid


class _ExpressionFormat(string.Formatter):
    # This class is used to extract the literal value from an expression
    # in the db
    # This is made easier by subclassing one of the 'fprintf' mechanisms
    # baked into python
    posmatch = re.compile('^n([0-9]*)$')
    nummatch = re.compile('[0-9]+')
    _supported_ops = {
        ast.Mult: operator.mul,
        ast.Div: operator.floordiv,
        ast.Mod: operator.mod,
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.LShift: operator.lshift,
        ast.RShift: operator.rshift,
        ast.BitAnd: operator.and_,
        ast.BitXor: operator.xor,
        ast.BitOr: operator.or_,
    }

    def __init__(self, nodeobj, nodename):
        self._nodeobj = nodeobj
        self._nodename = nodename
        self._numbers = None

    def _vformat(self, format_string, args, kwargs, used_args, recursion_depth,
                 auto_arg_index=False):
        return super()._vformat(format_string, args, kwargs, used_args,
                                recursion_depth, auto_arg_index)

    def get_field(self, field_name, args, kwargs):
        return field_name, field_name

    def format_field(self, val, format_spec):
        if ']' in format_spec:
            field_name = val + ':' + format_spec
            format_spec = ''
        else:
            field_name = val
        parsed = ast.parse(field_name)
        val = self._handle_ast_node(parsed.body[0].value)
        try:
            val = int(val)
        except Exception:
            pass
        formatted = format(val, format_spec)
        if len(formatted) > 16384:
            raise Exception('Field length exceeded during formatting')
        return formatted

    def _handle_ast_node(self, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        elif isinstance(node, ast.Attribute):
            #ok, we have something with a dot
            left = node
            key = ''
            while isinstance(left, ast.Attribute):
                # Loop through, to handle multi dot expressions
                # such as 'net.pxe.hwaddr'
                key = '.' + left.attr + key
                left = left.value
            if isinstance(left, ast.Name):
                key = left.id + key
            else:
                raise ValueError("Invalid AST structure: expected ast.Name at end of attribute chain")
            if (not key.startswith('custom.') and
                        _get_valid_attrname(key) not in allattributes.node):
                raise ValueError(
                    '{0} is not a valid attribute name'.format(key))
            val = self._expand_attribute(key)
            return val['value'] if val and 'value' in val else ""
        elif isinstance(node, ast.Name):
            var = node.id
            if var in ('node', 'nodename'):
                return self._nodename
            if var in _attraliases:
                val = self._expand_attribute(_attraliases[var])
                return val['value'] if 'value' in val else ""
            mg = re.match(self.posmatch, var)
            if mg:
                idx = int(mg.group(1))
                if self._numbers is None:
                    self._numbers = re.findall(self.nummatch, self._nodename)
                return int(self._numbers[idx - 1])
            else:
                if var in self._nodeobj:
                    val = self._expand_attribute(var)
                    return val['value'] if val and 'value' in val else ""
                elif (not var.startswith('custom.') and
                        _get_valid_attrname(var) not in allattributes.node):
                    raise ValueError(
                        '{0} is not a valid attribute name'.format(var))
        elif isinstance(node, ast.BinOp):
            optype = type(node.op)
            if optype not in self._supported_ops:
                raise Exception("Unsupported operation")
            op = self._supported_ops[optype]
            operand1 = int(self._handle_ast_node(node.left))
            operand2 = int(self._handle_ast_node(node.right))
            if op == operator.lshift:
                if operand2 > 256:
                    raise ValueError("Shift count must not exceed 256")
            if operand1 > 2 ** 256 or operand2 > 2 ** 256:
                raise ValueError("Operands must not exceed 2 ** 256")
            return op(operand1, operand2)
        elif isinstance(node, ast.Index):
            return self._handle_ast_node(node.value)
        elif isinstance(node, ast.UnaryOp):
            if isinstance(node.op, ast.USub):
                return 0 - self._handle_ast_node(node.operand)
            else:
                raise ValueError("Invalid operation in expression")
        elif isinstance(node, ast.Subscript):
            strval = self._handle_ast_node(node.value)
            if isinstance(node.slice, ast.Slice):
                lower = node.slice.lower
                if lower is None:
                    lower = 0
                else:
                    lower = self._handle_ast_node(lower)
                upper = node.slice.upper
                if upper is None:
                    return strval[lower:]
                else:
                    upper = self._handle_ast_node(upper)
                    return strval[lower:upper]
            else:
                index = self._handle_ast_node(node.slice)
                return strval[index]
        elif isinstance(node, ast.Constant):
            return node.value
        elif isinstance(node, ast.Call):
            key = ''
            baseval = ''
            if isinstance(node.func, ast.Attribute):
                fun_name = node.func.attr
                baseval = self._handle_ast_node(node.func.value)
            else:
                raise ValueError("Invalid function call syntax in expression")
            if fun_name == 'replace':
                if len(node.args) != 2:
                    raise ValueError("Invalid number of arguments to replace")
                arg1 = self._handle_ast_node(node.args[0])
                arg2 = self._handle_ast_node(node.args[1])
                return baseval.replace(arg1, arg2)
            elif fun_name == 'upper':
                return baseval.upper()
            elif fun_name == 'lower':
                return baseval.lower()
            elif fun_name == 'block_number':
                chunk_size = self._handle_ast_node(node.args[0])
                return (int(baseval) - 1) // chunk_size + 1
            elif fun_name == 'block_offset':
                chunk_size = self._handle_ast_node(node.args[0])
                return (int(baseval) - 1) % chunk_size + 1
            else:
                raise ValueError("Unsupported function in expression")
        else:
            raise ValueError("Unrecognized expression syntax")

    def _expand_attribute(self, key):
        if '_expressionkeys' not in self._nodeobj:
            self._nodeobj['_expressionkeys'] = set([key])
        else:
            self._nodeobj['_expressionkeys'].add(key)
        val = _decode_attribute(key, self._nodeobj,
                                formatter=self)
        return val


def _decode_attribute(attribute, nodeobj, formatter=None, decrypt=False):
    if attribute not in nodeobj:
        return None
    # if we have an expression and a formatter, that overrides 'value'
    # which may be out of date
    # get methods will skip the formatter allowing value to come on through
    # set methods induce recalculation as appropriate to get a cached value
    if 'expression' in nodeobj[attribute] and formatter is not None:
        retdict = copy.deepcopy(nodeobj[attribute])
        if 'value' in retdict:
            del retdict['value']
        try:
            retdict['value'] = formatter.format(retdict['expression'])
            if 'broken' in retdict:
                del retdict['broken']
        except Exception as e:
            retdict['broken'] = str(e)
        return retdict
    elif 'value' in nodeobj[attribute]:
        return nodeobj[attribute]
    elif 'cryptvalue' in nodeobj[attribute] and decrypt:
        retdict = copy.deepcopy(nodeobj[attribute])
        retdict['value'] = decrypt_value(nodeobj[attribute]['cryptvalue'])
        return retdict
    return nodeobj[attribute]


# my thinking at this point is that noderange and configdata  objects
# will be constructed and passed as part of a context object to plugins
# reasoning being that the main program will handle establishing the
# tenant context and then modules need not consider the current tenant
# most of the time as things are automatic

def _addchange(changeset, node, attrname):
    if node not in changeset:
        changeset[node] = {attrname: 1}
    else:
        changeset[node][attrname] = 1


async def hook_new_configmanagers(callback):
    """Register callback for new tenants

    From the point when this function is called until the end,
    callback may be invoked to indicate a new tenant and
    callback is notified to perform whatever tasks appropriate for
    a new tenant

    :param callback: Function to call for each possible config manager
    :returns: identifier that can be used to cancel this registration
    """
    #TODO(jbjohnso): actually live up to the promise of ongoing callbacks
    await callback(ConfigManager(None))
    try:
        for tenant in _cfgstore['tenant']:
            await callback(ConfigManager(tenant))
    except KeyError:
        pass


def attribute_name_is_invalid(attrname):
    if attrname.startswith('custom.') or attrname.startswith('net.') or attrname.startswith('power.'):
        return False
    if '?' in attrname or '*' in attrname:
        for attr in allattributes.node:
            if fnmatch.fnmatch(attr, attrname):
                return False
        return True
    attrname = _get_valid_attrname(attrname)
    return attrname not in allattributes.node


class ConfigManager(object):
    if os.name == 'nt':
        _cfgdir = os.path.join(
            os.getenv('SystemDrive'), '\\ProgramData', 'confluent', 'cfg')
    else:
        _cfgdir = "/etc/confluent/cfg"
    _cfgwriter = None
    _writepending = False
    _syncrunning = False
    _syncstate = threading.RLock()
    _attribwatchers = {}
    _nodecollwatchers = {}
    _notifierids = {}

    @property
    def _cfgstore(self):
        if self.tenant is None:
            return _cfgstore['main']
        return _cfgstore['tenant'][self.tenant]

    def __init__(self, tenant, decrypt=False, username=None, create_tenant=False):
        self.clientfiles = {}
        global _cfgstore
        self.inrestore = False
        if True: # with _initlock:
            if _cfgstore is None:
                init()
            self.decrypt = decrypt
            self.current_user = username
            if tenant is None:
                self.tenant = None
                if 'main' not in _cfgstore:
                    _cfgstore['main'] = {}
                    self._bg_sync_to_file()
                if 'nodegroups' not in self._cfgstore:  # This can happen during a clear... it seams... and if so it messes up...
                    self._cfgstore['nodegroups'] = {'everything': {'nodes': set()}}
                    _mark_dirtykey('nodegroups', 'everything', self.tenant)
                    self._bg_sync_to_file()
                if 'nodes' not in self._cfgstore:
                    self._cfgstore['nodes'] = {}
                    self._bg_sync_to_file()
                return
            elif 'tenant' not in _cfgstore and create_tenant:
                _cfgstore['tenant'] = {tenant: {}}
                self._bg_sync_to_file()
            elif tenant not in _cfgstore.get('tenant', {}) and create_tenant:
                _cfgstore['tenant'][tenant] = {}
                self._bg_sync_to_file()
            elif tenant and tenant not in _cfgstore.get('tenant', {}):
                raise ValueError("Tenant {0} does not exist".format(tenant))
            self.tenant = tenant
            if 'nodegroups' not in self._cfgstore:
                self._cfgstore['nodegroups'] = {'everything': {}}
                _mark_dirtykey('nodegroups', 'everything', self.tenant)
            if 'nodes' not in self._cfgstore:
                self._cfgstore['nodes'] = {}
            self._bg_sync_to_file()
            self.wait_for_sync()

    def add_client_file(self, clientfile):
        filename = os.path.normpath(clientfile.filename)
        if filename.startswith('../') or filename.startswith('..\\'):
            raise ValueError("Invalid filename: {0}".format(clientfile.filename))
        self.clientfiles[clientfile.filename] = clientfile.fileobject

    def close_client_files(self):
        for f in self.clientfiles:
            self.clientfiles[f].close()

    def get_collective_member(self, name):
        return get_collective_member(name)

    @classmethod
    def check_quorum(cls):
        return check_quorum()

    def filter_node_attributes(self, expression, nodes=None):
        """Filtered nodelist according to expression

        expression may be:
        attribute.name=value
        attribute.name==value
        attribute.name=~value
        attribute.name!=value
        attribute.name!~value

        == and != do strict equality.  The ~ operators do a regular expression.
        ! negates the sense of the match

        :param expression: The expression containing the criteria to match
        :param nodes: Optional iterable set of nodes to limit the check
        """
        exmatch = None
        yieldmatches = True
        if nodes is None:
            nodes = self._cfgstore['nodes']
        if '==' in expression:
            attribute, match = expression.split('==')
        elif '!=' in expression:
            attribute, match = expression.split('!=')
            yieldmatches = False
        elif '=~' in expression:
            attribute, match = expression.split('=~')
            exmatch = re.compile(match)
        elif '!~' in expression:
            attribute, match = expression.split('!~')
            exmatch = re.compile(match)
            yieldmatches = False
        elif '=' in expression:
            attribute, match = expression.split('=')
        else:
            raise Exception('Invalid Expression')
        if attribute.startswith('secret.') or attribute.startswith('custom.nodesecret.'):
            raise Exception('Filter by secret attributes is not supported')
        if attribute_name_is_invalid(attribute):
            raise ValueError(
                '{0} is not a valid attribute name'.format(attribute))
        for node in nodes:
            try:
                currvals = [self._cfgstore['nodes'][node][attribute]['value']]
            except KeyError:
                # Let's treat 'not set' as being an empty string for this path
                currvals = list(
                    [self._cfgstore['nodes'][node][x].get('value', '') 
                    for x in fnmatch.filter(self._cfgstore['nodes'][node], attribute)])
                currvals.append('')
            for currval in currvals:
                if exmatch:
                    if yieldmatches:
                        if exmatch.search(currval):
                            yield node
                            break
                    else:
                        if not exmatch.search(currval):
                            yield node
                            break
                else:
                    if yieldmatches:
                        if match == currval:
                            yield node
                            break
                    else:
                        if match != currval:
                            yield node
                            break

    def filter_nodenames(self, expression, nodes=None):
        """Filter nodenames by regular expression

        :param expression: Regular expression for matching nodenames
        :param nodes: Optional iterable of candidates
        """
        if nodes is None:
            nodes = self._cfgstore['nodes']
        expression = re.compile(expression)
        for node in nodes:
            if expression.search(node):
                yield node

    def watch_attributes(self, nodes, attributes, callback):
        """
        Watch a list of attributes for changes on a list of nodes.  The
        attributes may be literal, or a filename style wildcard like
        'net*.switch'

        :param nodes: An iterable of node names to be watching
        :param attributes: An iterable of attribute names to be notified about
        :param callback: A callback to process a notification

        Returns an identifier that can be used to unsubscribe from these
        notifications using remove_watcher
        """
        notifierid = random.randint(0, sys.maxsize)
        while notifierid in self._notifierids:
            notifierid = random.randint(0, sys.maxsize)
        self._notifierids[notifierid] = {'attriblist': []}
        if self.tenant not in self._attribwatchers:
            self._attribwatchers[self.tenant] = {}
        attribwatchers = self._attribwatchers[self.tenant]
        for node in nodes:
            if node not in attribwatchers:
                attribwatchers[node] = {}
            for attribute in attributes:
                self._notifierids[notifierid]['attriblist'].append(
                    (node, attribute))
                if attribute not in attribwatchers[node]:
                    attribwatchers[node][attribute] = {
                        notifierid: callback
                    }
                else:
                    attribwatchers[node][attribute][notifierid] = callback
                if '*' in attribute:
                    currglobs = attribwatchers[node].get('_attrglobs', set([]))
                    currglobs.add(attribute)
                    attribwatchers[node]['_attrglobs'] = currglobs
        return notifierid

    def watch_nodecollection(self, callback):
        """
        Watch the nodecollection for addition or removal of nodes.

        A watcher is notified prior after node has been added and before node
        is actually removed.

        :param callback: Function to call when a node is added or removed

        Returns an identifier that can be used to unsubscribe from these
        notifications using remove_watcher
        """
        # first provide an identifier for the calling code to
        # use in case of cancellation.
        # I anticipate no more than a handful of watchers of this sort, so
        # this loop should not have to iterate too many times
        notifierid = random.randint(0, sys.maxsize)
        while notifierid in self._notifierids:
            notifierid = random.randint(0, sys.maxsize)
        # going to track that this is a nodecollection type watcher,
        # but there is no additional data associated.
        self._notifierids[notifierid] = set(['nodecollection'])
        if self.tenant not in self._nodecollwatchers:
            self._nodecollwatchers[self.tenant] = {}
        self._nodecollwatchers[self.tenant][notifierid] = callback
        return notifierid

    def remove_watcher(self, watcher):
        # identifier of int would be a collection watcher
        if watcher not in self._notifierids:
            raise Exception("Invalid")
            # return
        if 'attriblist' in self._notifierids[watcher]:
            attribwatchers = self._attribwatchers[self.tenant]
            for nodeattrib in self._notifierids[watcher]['attriblist']:
                node, attrib = nodeattrib
                del attribwatchers[node][attrib][watcher]
        elif 'nodecollection' in self._notifierids[watcher]:
            del self._nodecollwatchers[self.tenant][watcher]
        else:
            raise Exception("Completely not a valid place to be")
        del self._notifierids[watcher]

    def list_users(self):
        try:
            return list(self._cfgstore['users'])
        except KeyError:
            return []

    def list_usergroups(self):
        try:
            return list(self._cfgstore['usergroups'])
        except KeyError:
            return []

    def get_user(self, name, decrypt=False):
        """Get user information from DB

        :param name: Name of the user

        Returns a dictionary describing parameters of a user.  These parameters
        may include numeric id (id), certificate thumbprint (certthumb),
        password hash (passhash, which currently is going to be PBKDF2 derived)
        full name (displayname), ...

        """
        try:
            ret = copy.deepcopy(self._cfgstore['users'][name])
            if decrypt:
                for key in ret:
                    if isinstance(ret[key], dict) and 'cryptvalue' in ret[key]:
                        ret[key]['value'] = decrypt_value(ret[key]['cryptvalue'])
            return ret

        except KeyError:
            return None

    def get_usergroup(self, groupname):
        """Get user group information from DB

        :param groupname: Name of the group

        Returns a dictionary describing parameters of a user group.
        This may include the role for users in the group to receive
        if no more specific information is found.

        """
        try:
            return copy.deepcopy(self._cfgstore['usergroups'][groupname])
        except KeyError:
            return None

    async def set_usergroup(self, groupname, attributemap):
        """Set usergroup attribute(s)

        :param groupname: the name of teh group to modify
        :param attributemap: The mapping of keys to values to set
        """
        if cfgleader:
            return await exec_on_leader('_rpc_master_set_usergroup', self.tenant,
                                  groupname, attributemap)
        if cfgstreams:
            await exec_on_followers('_rpc_set_usergroup', self.tenant, groupname,
                              attributemap)
        self._true_set_usergroup(groupname, attributemap)

    def _true_set_usergroup(self, groupname, attributemap):
        for attribute in attributemap:
            if attribute == 'role':
                therole = None
                for candrole in _validroles:
                    if candrole.lower().startswith(attributemap[attribute].lower()):
                        therole = candrole
                if therole not in _validroles:
                    raise ValueError(
                        'Unrecognized role "{0}" (valid roles: {1})'.format(attributemap[attribute], ','.join(_validroles)))
                attributemap[attribute] = therole
            self._cfgstore['usergroups'][groupname][attribute] = attributemap[attribute]
        _mark_dirtykey('usergroups', groupname, self.tenant)
        self._bg_sync_to_file()

    async def create_usergroup(self, groupname, role="Administrator"):
        """Create a new user

        :param groupname: The name of the user group
        :param role: The role the user should be considered.  Can be
                     "Administrator" or "Technician", defaults to
                     "Administrator"
        """
        if cfgleader:
            return await exec_on_leader('_rpc_master_create_usergroup', self.tenant,
                                  groupname, role)
        if cfgstreams:
            await exec_on_followers('_rpc_create_usergroup', self.tenant, groupname,
                              role)
        self._true_create_usergroup(groupname, role)

    def _true_create_usergroup(self, groupname, role="Administrator"):
        if 'usergroups' not in self._cfgstore:
            self._cfgstore['usergroups'] = {}
        groupname = confluent.util.stringify(groupname)
        if groupname in self._cfgstore['usergroups']:
            raise Exception("Duplicate groupname requested")
        if role is None:
            role = 'Administrator'
        for candrole in _validroles:
            if candrole.lower().startswith(role.lower()):
                role = candrole
                break
        if role not in _validroles:
            raise ValueError(
                'Unrecognized role "{0}" (valid roles: {1})'.format(
                    role, ','.join(_validroles)))
        self._cfgstore['usergroups'][groupname] = {'role': role}
        _mark_dirtykey('usergroups', groupname, self.tenant)
        self._bg_sync_to_file()

    async def del_usergroup(self, name):
        if cfgleader:
            return await exec_on_leader('_rpc_master_del_usergroup', self.tenant, name)
        if cfgstreams:
            await exec_on_followers('_rpc_del_usergroup', self.tenant, name)
        self._true_del_usergroup(name)

    def _true_del_usergroup(self, name):
        if name in self._cfgstore['usergroups']:
            del self._cfgstore['usergroups'][name]
            _mark_dirtykey('usergroups', name, self.tenant)
        self._bg_sync_to_file()

    async def set_user(self, name, attributemap):
        """Set user attribute(s)

        :param name: The login name of the user
        :param attributemap: A dict of key values to set
        """
        if cfgleader:
            return await exec_on_leader('_rpc_master_set_user', self.tenant, name,
                                  attributemap)
        if cfgstreams:
            await exec_on_followers('_rpc_set_user', self.tenant, name, attributemap)
        self._true_set_user(name, attributemap)

    def _true_set_user(self, name, attributemap):
        user = self._cfgstore['users'][name]
        for attribute in attributemap:
            if attribute == 'role':
                therole = None
                for candrole in _validroles:
                    if candrole.lower().startswith(attributemap[attribute].lower()):
                        therole = candrole
                if therole not in _validroles:
                    raise ValueError(
                        'Unrecognized role "{0}" (valid roles: {1})'.format(attributemap[attribute], ','.join(_validroles)))
                attributemap[attribute] = therole
            if attribute == 'password':
                salt = os.urandom(8)
                #TODO: WORKERPOOL, offload password set to a worker
                pw = attributemap[attribute]
                if not isinstance(pw, bytes):
                    pw = pw.encode('utf-8')
                crypted = hashlib.pbkdf2_hmac('sha256', pw, salt, 10000, dklen=32)
                user['cryptpass'] = (salt, crypted)
            elif attribute.startswith('secret.'):
                if attributemap[attribute] is None:
                    if attribute in user:
                        del user[attribute]
                    continue
                user[attribute] = {'cryptvalue': crypt_value(attributemap[attribute])}
            else:
                user[attribute] = attributemap[attribute]
        _mark_dirtykey('users', name, self.tenant)
        self._bg_sync_to_file()

    async def del_user(self, name):
        if cfgleader:
            return await exec_on_leader('_rpc_master_del_user', self.tenant, name)
        if cfgstreams:
            await exec_on_followers('_rpc_del_user', self.tenant, name)
        self._true_del_user(name)

    def _true_del_user(self, name):
        if name in self._cfgstore['users']:
            del self._cfgstore['users'][name]
            _mark_dirtykey('users', name, self.tenant)
        self._bg_sync_to_file()

    async def create_user(self, name,
                    role="Administrator", uid=None, displayname=None,
                    attributemap=None):
        """Create a new user

        :param name: The login name of the user
        :param role: The role the user should be considered.  Can be
                     "Administrator" or "Technician", defaults to
                     "Administrator"
        :param uid: Custom identifier number if desired.  Defaults to random.
        :param displayname: Optional long format name for UI consumption
        """
        if cfgleader:
            return await exec_on_leader('_rpc_master_create_user', self.tenant,
                                        name, role, uid, displayname, attributemap)
        if cfgstreams:
            await exec_on_followers('_rpc_create_user', self.tenant, name,
                              role, uid, displayname, attributemap)
        self._true_create_user(name, role, uid, displayname, attributemap)

    def _true_create_user(self, name, role="Administrator", uid=None,
                          displayname=None, attributemap=None):
        if 'idmap' not in _cfgstore['main']:
            _cfgstore['main']['idmap'] = {}
        if uid is None:
            uid = _generate_new_id()
        else:
            if uid in _cfgstore['main']['idmap']:
                raise Exception("Duplicate id requested")
        if 'users' not in self._cfgstore:
            self._cfgstore['users'] = {}
        name = confluent.util.stringify(name)
        if name in self._cfgstore['users']:
            raise Exception("Duplicate username requested")
        if role is None:
            role = 'Administrator'
        for candrole in _validroles:
            if candrole.lower().startswith(role.lower()):
                role = candrole
                break
        if role not in _validroles:
            raise ValueError(
                'Unrecognized role "{0}" (valid roles: {1})'.format(
                    role, ','.join(_validroles)))
        self._cfgstore['users'][name] = {'id': uid, 'role': role}
        if displayname is not None:
            self._cfgstore['users'][name]['displayname'] = displayname
        _cfgstore['main']['idmap'][uid] = {
            'tenant': self.tenant,
            'username': name,
            'role': role,
        }
        if attributemap:
            self._true_set_user(name, attributemap)
        _mark_dirtykey('users', name, self.tenant)
        _mark_dirtykey('idmap', uid)
        self._bg_sync_to_file()

    def is_node(self, node):
        return node in self._cfgstore['nodes']

    def is_nodegroup(self, nodegroup):
        return nodegroup in self._cfgstore['nodegroups']

    def get_groups(self, sizesort=False):
        if sizesort:
            return reversed(
                sorted(self._cfgstore['nodegroups'], key=lambda x: len(
                    self._cfgstore['nodegroups'][x]['nodes'])))
        return iter(self._cfgstore['nodegroups'])

    def list_nodes(self):
        try:
            return iter(self._cfgstore['nodes'])
        except KeyError:
            return []

    def get_nodegroup_attributes(self, nodegroup, attributes=()):
        cfgnodeobj = self._cfgstore['nodegroups'][nodegroup]
        if not attributes:
            attributes = cfgnodeobj
        nodeobj = {}
        for attribute in attributes:
            if attribute.startswith('_'):
                continue
            if attribute not in cfgnodeobj:
                continue
            nodeobj[attribute] = _decode_attribute(attribute, cfgnodeobj,
                                                   decrypt=self.decrypt)
        return nodeobj

    def expand_attrib_expression(self, nodelist, expression):
        if type(nodelist) in (unicode, str):
            nodelist = (nodelist,)
        for node in nodelist:
            cfgobj = self._cfgstore['nodes'][node]
            fmt = _ExpressionFormat(cfgobj, node)
            yield (node, fmt.format(expression))

    def _validate_attrib_expression(self, attrname, expression, node, owner):
        # Best-effort format check of an expression value: evaluate it
        # against the current configuration and apply any format validator
        # declared for the attribute to the result.  An expression that
        # cannot be evaluated yet (e.g. the node is still being created, or
        # it depends on an attribute not yet set) is let through; only a
        # cleanly evaluated but malformed result is rejected.
        validator = allattributes.node.get(
            _get_valid_attrname(attrname), {}).get('validate')
        if not validator:
            return
        try:
            value = next(self.expand_attrib_expression([node], expression))[1]
        except Exception:
            return
        if not value or not isinstance(value, str):
            return
        try:
            validator(value)
        except ValueError as e:
            raise ValueError(
                '{0} expression "{1}" on {2} evaluates to an invalid '
                'value: {3}'.format(attrname, expression, owner, e))

    def get_node_attributes(self, nodelist, attributes=(), decrypt=None):
        if decrypt is None:
            decrypt = self.decrypt
        retdict = {}
        if isinstance(nodelist, str) or isinstance(nodelist, unicode):
            nodelist = [nodelist]
        if isinstance(attributes, str) or isinstance(attributes, unicode):
            attributes = [attributes]
        relattribs = attributes
        for node in nodelist:
            if node not in self._cfgstore['nodes']:
                continue
            cfgnodeobj = self._cfgstore['nodes'][node]
            nodeobj = {}
            if len(attributes) == 0:
                relattribs = cfgnodeobj
            for attribute in relattribs:
                if attribute.startswith('_'):
                    # skip private things
                    continue
                if '*' in attribute:
                    for attr in fnmatch.filter(list(cfgnodeobj), attribute):
                        nodeobj[attr] = _decode_attribute(attr, cfgnodeobj,
                                                          decrypt=decrypt)
                if attribute not in cfgnodeobj:
                    continue
                # since the formatter is not passed in, the calculator is
                # skipped.  The decryption, however, we want to do only on
                # demand
                nodeobj[attribute] = _decode_attribute(attribute, cfgnodeobj,
                                                       decrypt=decrypt)
            retdict[node] = nodeobj
        return retdict

    def _node_added_to_group(self, node, group, changeset):
        try:
            nodecfg = self._cfgstore['nodes'][node]
            groupcfg = self._cfgstore['nodegroups'][group]
        except KeyError:  # something did not exist, nothing to do
            return
        for attrib in groupcfg:
            self._do_inheritance(nodecfg, attrib, node, changeset)
            _addchange(changeset, node, attrib)

    def _node_removed_from_group(self, node, group, changeset):
        try:
            nodecfg = self._cfgstore['nodes'][node]
        except KeyError:  # node did not exist, nothing to do
            return
        for attrib in list(nodecfg.keys()):
            if attrib.startswith("_"):
                continue
            if attrib == 'groups':
                continue
            try:
                if nodecfg[attrib]['inheritedfrom'] == group:
                    del nodecfg[attrib]  # remove invalid inherited data
                    self._do_inheritance(nodecfg, attrib, node, changeset)
                    _addchange(changeset, node, attrib)
                    _mark_dirtykey('nodes', node, self.tenant)
            except KeyError:  # inheritedfrom not set, move on
                pass

    def _do_inheritance(self, nodecfg, attrib, nodename, changeset,
                        srcgroup=None):
        # for now, just do single inheritance
        # TODO: concatenating inheritance if requested
        if attrib in ('nodes', 'groups'):
            #not attributes that should be considered here
            return
        if attrib in nodecfg and 'inheritedfrom' not in nodecfg[attrib]:
            return  # already has a non-inherited value set, nothing to do
        # if the attribute is not set, this will search for a candidate
        # if it is set, but inheritedfrom, search for a replacement, just
        # in case
        if 'groups' not in nodecfg:
            return
        for group in nodecfg['groups']:
            if attrib in self._cfgstore['nodegroups'][group]:
                if srcgroup is not None and group != srcgroup:
                    # skip needless deepcopy
                    return
                nodecfg[attrib] = \
                    copy.deepcopy(self._cfgstore['nodegroups'][group][attrib])
                nodecfg[attrib]['inheritedfrom'] = group
                self._refresh_nodecfg(nodecfg, attrib, nodename,
                                      changeset=changeset)
                _mark_dirtykey('nodes', nodename, self.tenant)
                return
            if srcgroup is not None and group == srcgroup:
                # break out
                return

    def _sync_groups_to_node(self, groups, node, changeset):
        for group in self._cfgstore['nodegroups']:
            if group not in groups:
                if node in self._cfgstore['nodegroups'][group]['nodes']:
                    self._cfgstore['nodegroups'][group]['nodes'].discard(node)
                    self._node_removed_from_group(node, group, changeset)
                    _mark_dirtykey('nodegroups', group, self.tenant)
        for group in groups:
            if group not in self._cfgstore['nodegroups']:
                self._cfgstore['nodegroups'][group] = {'nodes': set([node])}
                _mark_dirtykey('nodegroups', group, self.tenant)
            elif node not in self._cfgstore['nodegroups'][group]['nodes']:
                self._cfgstore['nodegroups'][group]['nodes'].add(node)
                _mark_dirtykey('nodegroups', group, self.tenant)
            # node was not already in given group, perform inheritence fixup
            self._node_added_to_group(node, group, changeset)

    def _sync_nodes_to_group(self, nodes, group, changeset):
        for node in self._cfgstore['nodes']:
            if node not in nodes and 'groups' in self._cfgstore['nodes'][node]:
                if group in self._cfgstore['nodes'][node]['groups']:
                    self._cfgstore['nodes'][node]['groups'].remove(group)
                    self._node_removed_from_group(node, group, changeset)
                    _mark_dirtykey('nodes', node, self.tenant)
        for node in nodes:
            if node not in self._cfgstore['nodes']:
                self._cfgstore['nodes'][node] = {'groups': [group]}
                _mark_dirtykey('nodes', node, self.tenant)
            elif group not in self._cfgstore['nodes'][node]['groups']:
                self._cfgstore['nodes'][node]['groups'].insert(0, group)
                _mark_dirtykey('nodes', node, self.tenant)
            else:
                continue  # next node, this node already in
            self._node_added_to_group(node, group, changeset)

    async def add_group_attributes(self, attribmap, checkconflict=False):
        if checkconflict:
            for groupname in attribmap:
                if groupname in self._cfgstore.get('nodes', {}):
                    raise ValueError('Group "{}" conflicts with an existing node'.format(groupname))
        await self.set_group_attributes(attribmap, autocreate=True)

    async def set_group_attributes(self, attribmap, autocreate=False, merge="replace", keydata=None, skipped=None):
        for group in attribmap:
            curr = attribmap[group]
            for attrib in curr:
                if attrib.startswith('crypted.'):
                    if not isinstance(curr[attrib], dict):
                        curr[attrib] = {'value': curr[attrib]}
                    if 'hashvalue' not in curr[attrib] and curr[attrib].get('value', None):
                        curr[attrib]['hashvalue'] = hashcrypt_value(
                            curr[attrib]['value'])
                        if 'grubhashvalue' not in curr[attrib]:
                            curr[attrib]['grubhashvalue'] = grub_hashcrypt_value(
                                curr[attrib]['value'])
                    if 'value' in curr[attrib]:
                        del curr[attrib]['value']
                if 'expression' in curr[attrib]:
                    ExpressionChecker().format(curr[attrib]['expression'])
        if cfgleader:  # currently config slave to another
            return await exec_on_leader('_rpc_master_set_group_attributes',
                                        self.tenant, attribmap, autocreate)
        if cfgstreams:
            await exec_on_followers('_rpc_set_group_attributes', self.tenant,
                              attribmap, autocreate)
        self._true_set_group_attributes(attribmap, autocreate, merge=merge, keydata=keydata, skipped=skipped)

    def _true_set_group_attributes(self, attribmap, autocreate=False, merge="replace", keydata=None, skipped=None):
        changeset = {}
        for group in list(attribmap):
            if group == '':
                raise ValueError('"{0}" is not a valid group name'.format(
                    group))
            if autocreate:
                try:
                    noderange._parser.parseString(
                        '({0})'.format(group)).asList()
                except noderange.pp.ParseException:
                    raise ValueError('"{0}" is not a valid group name'.format(
                        group))
            if not autocreate and group not in self._cfgstore['nodegroups']:
                raise ValueError("{0} group does not exist".format(group))
            if merge == 'skip' and group in self._cfgstore['nodegroups']:
                if skipped is not None:
                    skipped.append(group)
                del attribmap[group]
                continue
            for attr in list(attribmap[group]):
                # first do a pass to normalize out any aliased attribute names
                if attr in _attraliases:
                    newattr = _attraliases[attr]
                    attribmap[group][newattr] = attribmap[group][attr]
                    del attribmap[group][attr]
            if 'noderange' in attribmap[group]:
                if len(attribmap[group]) > 1:
                    raise ValueError('noderange attribute must be set by itself')
            for attr in attribmap[group]:
                if attr in _attraliases:
                    newattr = _attraliases[attr]
                    attribmap[group][newattr] = attribmap[group][attr]
                    del attribmap[group][attr]
                if attr not in ('nodes', 'noderange'):
                    attrval = fixup_attribute(attr, attribmap[group][attr])
                    if attribute_is_invalid(attr, attrval):
                        errstr = "{0} attribute is invalid".format(attr)
                        raise ValueError(errstr)
                    validate_attribute_value(attr, attrval,
                                             'group {0}'.format(group))
                    if isinstance(attrval, dict) and 'expression' in attrval:
                        for member in self._cfgstore['nodegroups'].get(
                                group, {}).get('nodes', []):
                            self._validate_attrib_expression(
                                attr, attrval['expression'], member,
                                'group {0} member {1}'.format(group, member))
                    attribmap[group][attr] = attrval
                if attr == 'nodes':
                    if isinstance(attribmap[group][attr], dict):
                        currnodes = list(self.get_nodegroup_attributes(
                            group, ['nodes']).get('nodes', []))
                        if attribmap[group][attr].get('prepend', False):
                            newnodes = noderange.NodeRange(attribmap[group][attr][
                                'prepend'], config=self).nodes
                            pendingnodes = set([])
                            for newnode in newnodes:
                                if newnode in currnodes:
                                    raise ValueError('{0} is already in group {1}'.format(newnode, group))
                                if newnode in pendingnodes:
                                    raise ValueError('{0} is listed multiple times')
                                pendingnodes.add(newnode)
                            attribmap[group][attr] = list(
                                newnodes) + currnodes
                        elif attribmap[group][attr].get('remove', False):
                            delnodes = noderange.NodeRange(
                                attribmap[group][attr]['remove'],
                                config=self).nodes
                            for node in delnodes:
                                if node not in currnodes:
                                    raise ValueError('node "{0}" is not a member of {1}'.format(node, group))
                            attribmap[group][attr] = [
                                x for x in currnodes if x not in delnodes]
                    if not isinstance(attribmap[group][attr], list):
                        if type(attribmap[group][attr]) is unicode or type(attribmap[group][attr]) is str:
                            attribmap[group][attr] = noderange.NodeRange(
                                attribmap[group][attr], config=self).nodes
                        else:
                            raise ValueError("nodes attribute on group must be list")
                    for node in attribmap[group]['nodes']:
                        if node not in self._cfgstore['nodes']:
                            raise ValueError(
                                "{0} node does not exist to add to {1}".format(
                                    node, group))
        for group in attribmap:
            group = confluent.util.stringify(group)
            if group not in self._cfgstore['nodegroups']:
                self._cfgstore['nodegroups'][group] = {'nodes': set()}
            cfgobj = self._cfgstore['nodegroups'][group]
            if 'noderange' in attribmap[group] and attribmap[group]['noderange']:
                if cfgobj['nodes']:
                    raise ValueError('Cannot set both nodes and noderange on group')
                if set(cfgobj) - set(['noderange', 'nodes']):
                    raise ValueError('Cannot set noderange on a group with attributes')
            elif 'noderange' in cfgobj and cfgobj['noderange']:
                raise ValueError('Attributes cannot be set on a group with a noderange')
            for attr in attribmap[group]:
                if attr == 'nodes':
                    newdict = set(attribmap[group][attr])
                elif (isinstance(attribmap[group][attr], str) or
                        isinstance(attribmap[group][attr], unicode) or
                        isinstance(attribmap[group][attr], bool)):
                    newdict = {'value': attribmap[group][attr]}
                else:
                    newdict = attribmap[group][attr]
                if keydata and (attr.startswith('secret.') or attr.startswith('custom.nodesecret.')) and 'cryptvalue' in newdict:
                    newdict['value'] = decrypt_value(newdict['cryptvalue'], keydata['cryptkey'], keydata['integritykey'])
                    del newdict['cryptvalue']
                if 'value' in newdict and (attr.startswith('secret.') or attr.startswith('custom.nodesecret.')):
                    newdict['cryptvalue'] = crypt_value(newdict['value'])
                    del newdict['value']
                if 'value' in newdict and attr.startswith("crypted."):
                    newdict['hashvalue'] = hashcrypt_value(newdict['value'])
                    del newdict['value']
                cfgobj[attr] = newdict
                if attr == 'nodes':
                    self._sync_nodes_to_group(group=group,
                                              nodes=attribmap[group]['nodes'],
                                              changeset=changeset)
                elif attr != 'noderange':  # update inheritence
                    for node in cfgobj['nodes']:
                        nodecfg = self._cfgstore['nodes'][node]
                        self._do_inheritance(nodecfg, attr, node, changeset,
                                             srcgroup=group)
                        _addchange(changeset, node, attr)
            _mark_dirtykey('nodegroups', group, self.tenant)
        self._notif_attribwatchers(changeset)
        self._bg_sync_to_file()

    async def clear_group_attributes(self, groups, attributes):
        if cfgleader:
            return await exec_on_leader('_rpc_master_clear_group_attributes',
                                  self.tenant, groups, attributes)
        if cfgstreams:
            await exec_on_followers('_rpc_clear_group_attributes', self.tenant,
                              groups, attributes)
        self._true_clear_group_attributes(groups, attributes)

    def _true_clear_group_attributes(self, groups, attributes):
        changeset = {}
        realattributes = []
        for attrname in list(attributes):
            if attrname in _attraliases:
                realattributes.append(_attraliases[attrname])
            else:
                realattributes.append(attrname)
        attributes = realattributes
        if type(groups) in (str, unicode):
            groups = (groups,)
        for group in groups:                
                group = confluent.util.stringify(group)
                try:
                    groupentry = self._cfgstore['nodegroups'][group]
                except KeyError:
                    continue
                for attrib in attributes:
                    if attrib == 'nodes':
                        groupentry['nodes'] = set()
                        self._sync_nodes_to_group(
                            group=group, nodes=(), changeset=changeset)
                    else:
                        try:
                            del groupentry[attrib]
                        except KeyError:
                            pass
                        for node in groupentry['nodes']:
                            nodecfg = self._cfgstore['nodes'][node]
                            try:
                                delnodeattrib = (
                                    nodecfg[attrib]['inheritedfrom'] == group)
                            except KeyError:
                                delnodeattrib = False
                            if delnodeattrib:
                                del nodecfg[attrib]
                                self._do_inheritance(nodecfg, attrib, node,
                                                     changeset)
                                _addchange(changeset, node, attrib)
                                _mark_dirtykey('nodes', node, self.tenant)
                _mark_dirtykey('nodegroups', group, self.tenant)
        self._notif_attribwatchers(changeset)
        self._bg_sync_to_file()

    def _refresh_nodecfg(self, cfgobj, attrname, node, changeset):
        exprmgr = None
        if 'expression' in cfgobj[attrname]:  # evaluate now
            if exprmgr is None:
                exprmgr = _ExpressionFormat(cfgobj, node)
            cfgobj[attrname] = _decode_attribute(attrname, cfgobj,
                                                 formatter=exprmgr)
        if ('_expressionkeys' in cfgobj and
                attrname in cfgobj['_expressionkeys']):
            if exprmgr is None:
                exprmgr = _ExpressionFormat(cfgobj, node)
            self._recalculate_expressions(cfgobj, formatter=exprmgr, node=node,
                                          changeset=changeset)

    def _notif_attribwatchers(self, nodeattrs):
        if self.tenant not in self._attribwatchers:
            return
        if self.inrestore:
            # Do not stir up attribute watchers during a collective join or DB restore,
            # it's too hectic of a time to react
            return
        notifdata = {}
        attribwatchers = self._attribwatchers[self.tenant]
        for node in nodeattrs:
            if node not in attribwatchers:
                continue
            attribwatcher = attribwatchers[node]
            # usually, we will only look at the specific attribute keys that
            # have had change flagged, so set up to iterate through only those
            checkattrs = nodeattrs[node]
            if '_nodedeleted' in nodeattrs[node]:
                # in the case of a deleted node, we want to iterate through
                # *all* attributes that the node might have had set prior
                # to deletion, to make all watchers aware of the removed
                # node and take appropriate action
                checkattrs = attribwatcher
            globattrs = {}
            for attrglob in attribwatcher.get('_attrglobs', []):
                for matched in fnmatch.filter(list(checkattrs), attrglob):
                    globattrs[matched] = attrglob
            for attrname in checkattrs:
                if attrname == '_attrglobs':
                    continue
                watchkey = attrname
                # the attrib watcher could still have a glob
                if attrname not in attribwatcher:
                    if attrname in globattrs:
                        watchkey = globattrs[attrname]
                    else:
                        continue
                for notifierid in attribwatcher[watchkey]:
                    if notifierid in notifdata:
                        if node in notifdata[notifierid]['nodeattrs']:
                            notifdata[notifierid]['nodeattrs'][node].append(
                                attrname)
                        else:
                            notifdata[notifierid]['nodeattrs'][node] = [
                                attrname]
                    else:
                        notifdata[notifierid] = {
                            'nodeattrs': {node: [attrname]},
                            'callback': attribwatcher[watchkey][notifierid]
                        }
        for watcher in notifdata:
            watcher = notifdata[watcher]
            callback = watcher['callback']
            tasks.spawn(_do_notifier(self, watcher, callback))

    async def del_nodes(self, nodes):
        if isinstance(nodes, set):
            nodes = list(nodes)  # msgpack can't handle set
        if cfgleader:  # slaved to a collective
            return await exec_on_leader('_rpc_master_del_nodes', self.tenant,
                                        nodes)
        if cfgstreams:
            await exec_on_followers('_rpc_del_nodes', self.tenant, nodes)
        await self._true_del_nodes(nodes)

    async def _true_del_nodes(self, nodes):
        if self.tenant in self._nodecollwatchers:
            for watcher in self._nodecollwatchers[self.tenant]:
                watcher = self._nodecollwatchers[self.tenant][watcher]
                watched = watcher(added=(), deleting=nodes, renamed=(), configmanager=self)
                if watched is not None:
                    await watched
        changeset = {}
        for node in confluent.util.natural_sort(nodes):
            # set a reserved attribute for the sake of the change notification
            # framework to trigger on
            changeset[node] = {'_nodedeleted': 1}
            node = confluent.util.stringify(node)
            if node in self._cfgstore['nodes']:
                self._sync_groups_to_node(node=node, groups=[],
                                          changeset=changeset)
                nidx = self._cfgstore['nodes'][node].get('id.index', {}).get('value', None)
                if nidx is not None:
                    currmaxidx = get_global('max_node_index')
                    freeindexes = get_global('free_node_indexes')
                    if not freeindexes:
                        freeindexes = []
                    if nidx == currmaxidx - 1:
                        currmaxidx = currmaxidx - 1
                        while _is_free_index(freeindexes, currmaxidx - 1):
                            _remove_free_index(freeindexes, currmaxidx - 1)
                            currmaxidx = currmaxidx - 1
                        set_global('max_node_index', currmaxidx)
                    else:
                        lastindex = freeindexes[-1] if freeindexes else [-2, -2]
                        if not isinstance(lastindex, list):
                            lastindex = [lastindex, lastindex]
                        if nidx == lastindex[1] + 1:
                            lastindex[1] = nidx
                            if freeindexes:
                                freeindexes[-1] = lastindex
                        else:
                            freeindexes.append(nidx)
                    set_global('free_node_indexes', freeindexes)
                del self._cfgstore['nodes'][node]
                _mark_dirtykey('nodes', node, self.tenant)
        self._notif_attribwatchers(changeset)
        self._bg_sync_to_file()

    async def del_groups(self, groups):
        if cfgleader:
            return await exec_on_leader('_rpc_master_del_groups', self.tenant,
                                  groups)
        if cfgstreams:
            await exec_on_followers('_rpc_del_groups', self.tenant, groups)
        self._true_del_groups(groups)

    def _true_del_groups(self, groups):
        changeset = {}
        for group in groups:
            if group in self._cfgstore['nodegroups']:
                self._sync_nodes_to_group(group=group, nodes=[],
                                          changeset=changeset)
                del self._cfgstore['nodegroups'][group]
                _mark_dirtykey('nodegroups', group, self.tenant)
        self._notif_attribwatchers(changeset)
        self._bg_sync_to_file()

    async def clear_node_attributes(self, nodes, attributes, warnings=None):
        if cfgleader:
            mywarnings = await exec_on_leader('_rpc_master_clear_node_attributes',
                                  self.tenant, nodes, attributes)
            if mywarnings and warnings is not None:
                warnings.extend(mywarnings)
            return
        if cfgstreams:
            await exec_on_followers('_rpc_clear_node_attributes', self.tenant,
                              nodes, attributes)
        self._true_clear_node_attributes(nodes, attributes, warnings)

    def _true_clear_node_attributes(self, nodes, attributes, warnings=None):
        # accumulate all changes into a changeset and push in one go
        changeset = {}
        realattributes = []
        for attrname in list(attributes):
            if attrname in _attraliases:
                realattributes.append(_attraliases[attrname])
            else:
                realattributes.append(attrname)
        attributes = realattributes
        for node in nodes:
            node = confluent.util.stringify(node)
            try:
                nodek = self._cfgstore['nodes'][node]
            except KeyError:
                continue
            recalcexpressions = False
            for attrib in attributes:
                if attrib in nodek and 'inheritedfrom' not in nodek[attrib]:
                    # if the attribute is set and not inherited,
                    # delete it and check for inheritence to backfil data
                    del nodek[attrib]
                    self._do_inheritance(nodek, attrib, node, changeset)
                    if warnings is not None:
                        if attrib in nodek:
                            warnings.append('The attribute "{}" was defined specifically for the node and clearing now has a value inherited from the group "{}"'.format(attrib, nodek[attrib]['inheritedfrom']))
                    _addchange(changeset, node, attrib)
                    _mark_dirtykey('nodes', node, self.tenant)
                elif attrib in nodek:
                    if warnings is not None:
                        warnings.append('The attribute "{0}" is inherited from group "{1}", leaving the inherited value alone (use "{0}=" with no value to explicitly blank the value if desired)'.format(attrib, nodek[attrib]['inheritedfrom']))
                else:
                    if warnings is not None:
                        warnings.append('Attribute "{}" is either already cleared, or does not match a defined attribute (if referencing an attribute group, try a wildcard)'.format(attrib))
                if ('_expressionkeys' in nodek and
                        attrib in nodek['_expressionkeys']):
                    recalcexpressions = True
            if recalcexpressions:
                exprmgr = _ExpressionFormat(nodek, node)
                self._recalculate_expressions(nodek, formatter=exprmgr,
                                              node=node, changeset=changeset)
        self._notif_attribwatchers(changeset)
        self._bg_sync_to_file()

    async def add_node_attributes(self, attribmap, checkconflict=False):
        if checkconflict:
            for nodename in attribmap:
                if nodename in self._cfgstore.get('nodegroups', {}):
                    raise ValueError('Node "{}" conflicts with an existing group'.format(nodename))
        await self.set_node_attributes(attribmap, autocreate=True)

    async def rename_nodes(self, renamemap):
        if cfgleader:
            return await exec_on_leader('_rpc_master_rename_nodes', self.tenant,
            renamemap)
        if cfgstreams:
            await exec_on_followers('_rpc_rename_nodes', self.tenant, renamemap)
        self._true_rename_nodes(renamemap)

    def _true_rename_nodes(self, renamemap):
        oldnames = set(renamemap)
        exprmgr = None
        currnodes = set(self._cfgstore['nodes'])
        missingnodes = oldnames - currnodes
        if missingnodes:
            raise ValueError(
                'The following nodes to rename do not exist: {0}'.format(
                    ','.join(missingnodes)))
        newnames = set([])
        for name in renamemap:
            if renamemap[name] in newnames:
                raise ValueError('Requested to rename multiple nodes to the same name: {0}'.format(renamemap[name]))
            newnames.add(renamemap[name])
        if newnames & currnodes:
            raise ValueError(
                'The following requested new names conflict with existing nodes: {0}'.format(
                    ','.join(newnames & currnodes)))
        for name in renamemap:
            self._cfgstore['nodes'][renamemap[name]] = self._cfgstore['nodes'][name]
            del self._cfgstore['nodes'][name]
            _mark_dirtykey('nodes', name, self.tenant)
            _mark_dirtykey('nodes', renamemap[name], self.tenant)
            for group in self._cfgstore['nodes'][renamemap[name]].get('groups', []):
                self._cfgstore['nodegroups'][group]['nodes'].discard(name)
                self._cfgstore['nodegroups'][group]['nodes'].add(renamemap[name])
                _mark_dirtykey('nodegroups', group, self.tenant)
            cfgobj = self._cfgstore['nodes'][renamemap[name]]
            node = renamemap[name]
            changeset = {}
            if exprmgr is None:
                exprmgr = _ExpressionFormat(cfgobj, node)
            self._recalculate_expressions(cfgobj, formatter=exprmgr, node=renamemap[name], changeset=changeset)
        if self.tenant in self._nodecollwatchers:
            nodecollwatchers = self._nodecollwatchers[self.tenant]
            for watcher in nodecollwatchers:
                watcher = nodecollwatchers[watcher]
                tasks.spawn(_do_add_watcher(watcher, (), self, renamemap))
        self._bg_sync_to_file()

    async def rename_nodegroups(self, renamemap):
        if cfgleader:
            return await exec_on_leader('_rpc_master_rename_nodegroups', self.tenant, renamemap)
        if cfgstreams:
            await exec_on_followers('_rpc_rename_nodegroups', self.tenant, renamemap)
        self._true_rename_groups(renamemap)

    def _true_rename_groups(self, renamemap):
        oldnames = set(renamemap)
        currgroups = set(self._cfgstore['nodegroups'])
        missinggroups = oldnames - currgroups
        if missinggroups:
            raise ValueError(
                'The following groups to rename do not exist: {0}'.format(
                    ','.join(missinggroups)))
        newnames = set([])
        for name in renamemap:
            if renamemap[name] in newnames:
                raise ValueError('Requested to rename multiple groups to the same name: {0}'.format(name))
            newnames.add(renamemap[name])
        if newnames & currgroups:
            raise ValueError(
                'The following requested new names conflict with existing groups: {0}'.format(
                    ','.join(newnames & currgroups)))
        for name in renamemap:
            self._cfgstore['nodegroups'][renamemap[name]] = self._cfgstore['nodegroups'][name]
            del self._cfgstore['nodegroups'][name]
            _mark_dirtykey('nodegroups', name, self.tenant)
            _mark_dirtykey('nodegroups', renamemap[name], self.tenant)
            for node in self._cfgstore['nodegroups'][renamemap[name]].get('nodes', []):
                lidx = self._cfgstore['nodes'][node]['groups'].index(name)
                self._cfgstore['nodes'][node]['groups'][lidx] = renamemap[name]
                _mark_dirtykey('nodes', node, self.tenant)
            for node in self._cfgstore['nodegroups'][renamemap[name]].get('nodes', []):
                 self._node_removed_from_group(node, name, {})
                 self._node_added_to_group(node, renamemap[name], {})
        self._bg_sync_to_file()



    async def set_node_attributes(self, attribmap, autocreate=False, merge="replace", keydata=None, skipped=None):
        for node in attribmap:
            curr = attribmap[node]
            for attrib in curr:
                if 'expression' in curr[attrib]:
                    ExpressionChecker().format(curr[attrib]['expression'])
                if attrib.startswith('crypted.'):
                    if not isinstance(curr[attrib], dict):
                        curr[attrib] = {'value': curr[attrib]}
                    if 'hashvalue' not in curr[attrib] and curr[attrib].get('value', None):
                        curr[attrib]['hashvalue'] = hashcrypt_value(
                            curr[attrib]['value'])
                        if 'grubhashvalue' not in curr[attrib]:
                            curr[attrib]['grubhashvalue'] = grub_hashcrypt_value(
                                curr[attrib]['value'])
                    if 'value' in curr[attrib]:
                        del curr[attrib]['value']
        if cfgleader:  # currently config slave to another
            return await exec_on_leader('_rpc_master_set_node_attributes',
                                        self.tenant, attribmap, autocreate)
        if cfgstreams:
            await exec_on_followers('_rpc_set_node_attributes',
                                   self.tenant, attribmap, autocreate)
        self._true_set_node_attributes(attribmap, autocreate, merge, keydata, skipped)

    def _true_set_node_attributes(self, attribmap, autocreate, merge="replace", keydata=None, skipped=None):
        newnodes = []
        changeset = {}
        # first do a sanity check of the input upfront
        # this mitigates risk of arguments being partially applied
        for node in list(attribmap):
            node = confluent.util.stringify(node)
            if node == '':
                raise ValueError('"{0}" is not a valid node name'.format(node))
            if autocreate:
                try:
                    noderange._parser.parseString(
                        '({0})'.format(node)).asList()
                except noderange.pp.ParseException:
                    raise ValueError(
                        '"{0}" is not a valid node name'.format(node))
            if autocreate is False and node not in self._cfgstore['nodes']:
                raise ValueError("node {0} does not exist".format(node))
            if merge == "skip" and node in self._cfgstore['nodes']:
                del attribmap[node]
                if skipped is not None:
                    skipped.append(node)
                continue
            # callers may pass one dict for several nodes (nodedefine with a
            # noderange), give each node its own copy before storing it
            attribmap[node] = copy.deepcopy(attribmap[node])
            if 'groups' not in attribmap[node] and node not in self._cfgstore['nodes']:
                attribmap[node]['groups'] = []
            for attrname in list(attribmap[node]):
                if attrname in _attraliases:
                    truename = _attraliases[attrname]
                    attribmap[node][truename] = attribmap[node][attrname]
                    del attribmap[node][attrname]
            for attrname in attribmap[node]:
                attrval = attribmap[node][attrname]
                try:
                    if (allattributes.node[attrname]['type'] == 'list' and
                            type(attrval) in (str, unicode)):
                        attrval = attrval.split(",")
                except KeyError:
                    pass
                if attrname == 'groups':
                    if isinstance(attribmap[node]['groups'], dict):
                        currgroups = self.get_node_attributes(
                            node, 'groups').get(node, {}).get('groups', [])
                        if attribmap[node]['groups'].get('prepend', False):
                            newgroups = attribmap[node]['groups'][
                                'prepend'].split(',')
                            pendinggroups = set([])
                            for newgroup in newgroups:
                                if newgroup in currgroups:
                                    raise ValueError('Node {0} is already in group {1}'.format(node, newgroup))
                                if newgroup in pendinggroups:
                                    raise ValueError('Group {0} has been specified multiple times'.format(newgroup))
                                pendinggroups.add(newgroup)
                            attribmap[node]['groups'] = newgroups + currgroups
                        elif attribmap[node]['groups'].get('remove', False):
                            delgroups = attribmap[node]['groups'][
                                'remove'].split(',')
                            for group in delgroups:
                                if group not in currgroups:
                                    raise ValueError("node {0} is not a member of group {1}".format(node, group))
                            newgroups = [
                                x for x in currgroups if x not in delgroups]
                            attribmap[node]['groups'] = newgroups
                    elif type(attribmap[node]['groups']) != list:
                        attribmap[node]['groups']=attribmap[node]['groups'].split(",")
                    for group in attribmap[node]['groups']:
                        if group not in self._cfgstore['nodegroups']:
                            raise ValueError(
                                "group {0} does not exist".format(group))
                    if ('everything' in self._cfgstore['nodegroups'] and
                            'everything' not in attribmap[node]['groups']):
                        attribmap[node]['groups'].append('everything')
                else:
                    attrval = fixup_attribute(attrname, attrval)
                    if attribute_is_invalid(attrname, attrval):
                        errstr = "{0} attribute on node {1} is invalid".format(
                            attrname, node)
                        raise ValueError(errstr)
                    validate_attribute_value(attrname, attrval,
                                             'node {0}'.format(node))
                    if isinstance(attrval, dict) and 'expression' in attrval:
                        self._validate_attrib_expression(
                            attrname, attrval['expression'], node,
                            'node {0}'.format(node))
                    attribmap[node][attrname] = attrval
        for node in confluent.util.natural_sort(attribmap):
            node = confluent.util.stringify(node)
            exprmgr = None
            if node not in self._cfgstore['nodes']:
                newnodes.append(node)
                freeindexes = get_global('free_node_indexes')
                if not freeindexes:
                    freeindexes = []
                if _count_freeindexes(freeindexes) > 128:  # tend to leave freed indexes disused until a lot have accumulated
                    if isinstance(freeindexes[0], list):
                        nidx = freeindexes[0][0]
                        freeindexes[0][0] = nidx + 1
                        if freeindexes[0][0] == freeindexes[0][1]:
                            freeindexes[0] = freeindexes[0][0]
                    else:
                        nidx = freeindexes.pop(0)
                    set_global('free_node_indexes', freeindexes)
                else:
                    nidx = get_global('max_node_index')
                    if nidx is None:
                        nidx = 1
                    set_global('max_node_index', nidx + 1)
                self._cfgstore['nodes'][node] = {'id.index': {'value': nidx}}
                if merge == "skip":
                    # the index just allocated is known to be free, while an
                    # index carried in from a merged backup may already be
                    # assigned to a node in this database
                    attribmap[node].pop('id.index', None)
            cfgobj = self._cfgstore['nodes'][node]
            recalcexpressions = False
            for attrname in attribmap[node]:
                if (isinstance(attribmap[node][attrname], str) or
                        isinstance(attribmap[node][attrname], unicode) or
                        isinstance(attribmap[node][attrname], bool)):
                    newdict = {'value': attribmap[node][attrname]}
                else:
                    newdict = attribmap[node][attrname]
                # add check here, skip None attributes
                if newdict is None:
                    continue
                if keydata and (attrname.startswith('secret.') or attrname.startswith('custom.nodesecret.')) and 'cryptvalue' in newdict:
                    newdict['value'] = decrypt_value(newdict['cryptvalue'], keydata['cryptkey'], keydata['integritykey'])
                    del newdict['cryptvalue']
                if 'value' in newdict and (attrname.startswith('secret.') or attrname.startswith('custom.nodesecret.')):
                    newdict['cryptvalue'] = crypt_value(newdict['value'])
                    del newdict['value']
                if 'value' in newdict and attrname.startswith("crypted."):
                    newdict['hashvalue'] = hashcrypt_value(newdict['value'])
                    newdict['grubhashvalue'] = grub_hashcrypt_value(
                        newdict['value'])
                    del newdict['value']
                cfgobj[attrname] = newdict
                if attrname == 'groups':
                    self._sync_groups_to_node(node=node,
                                              groups=attribmap[node]['groups'],
                                              changeset=changeset)
                if ('_expressionkeys' in cfgobj and
                        attrname in cfgobj['_expressionkeys']):
                    recalcexpressions = True
                if 'expression' in cfgobj[attrname]:  # evaluate now
                    if exprmgr is None:
                        exprmgr = _ExpressionFormat(cfgobj, node)
                    cfgobj[attrname] = _decode_attribute(attrname, cfgobj,
                                                         formatter=exprmgr)
                # if any code is watching these attributes, notify
                # them of the change
                _addchange(changeset, node, attrname)
                _mark_dirtykey('nodes', node, self.tenant)
            if recalcexpressions:
                if exprmgr is None:
                    exprmgr = _ExpressionFormat(cfgobj, node)
                self._recalculate_expressions(cfgobj, formatter=exprmgr,
                                              node=node, changeset=changeset)
        self._notif_attribwatchers(changeset)
        if newnodes:
            if self.tenant in self._nodecollwatchers:
                nodecollwatchers = self._nodecollwatchers[self.tenant]
                for watcher in nodecollwatchers:
                    watcher = nodecollwatchers[watcher]
                    tasks.spawn(_do_add_watcher(watcher, newnodes, self))
        self._bg_sync_to_file()
        #TODO: wait for synchronization to suceed/fail??)

    async def _load_from_json(self, jsondata, sync=True, merge=False, keydata=None, skipped=None):
        self.inrestore = True
        try:
            await self._load_from_json_backend(jsondata, sync=True, merge=merge, keydata=keydata, skipped=skipped)
        finally:
            self.inrestore = False

    async def _load_from_json_backend(self, jsondata, sync=True, merge=False, keydata=None, skipped=None):
        """Load fresh configuration data from jsondata

        :param jsondata: String of jsondata
        :return:
        """
        if not skipped:
            skipped = {'nodes': None, 'nodegroups': None}
        dumpdata = json.loads(jsondata)
        tmpconfig = {}
        for confarea in _config_areas:
            if confarea not in dumpdata:
                continue
            if confarea in ('nodes', 'nodegroups'):
                configarea = _get_validated_config_area(dumpdata, confarea)
            else:
                configarea = dumpdata[confarea]
            tmpconfig[confarea] = {}
            for element in configarea:
                newelement = copy.deepcopy(configarea[element])
                try:
                    noderange._parser.parseString(
                        '({0})'.format(element)).asList()
                except noderange.pp.ParseException:
                    raise ValueError(
                        '"{0}" is not a supported name, it must be renamed or '
                        'removed from backup to restore'.format(element))
                for attribute in configarea[element]:
                    if newelement[attribute] == '*REDACTED*':
                        raise Exception(
                            "Unable to restore from redacted backup")
                    elif attribute == 'cryptpass':
                        passparts = newelement[attribute].split('!')
                        newelement[attribute] = tuple([base64.b64decode(x)
                                                       for x in passparts])
                    elif 'cryptvalue' in newelement[attribute]:
                        bincrypt = newelement[attribute]['cryptvalue']
                        bincrypt = tuple([base64.b64decode(x)
                                          for x in bincrypt.split('!')])
                        newelement[attribute]['cryptvalue'] = bincrypt
                    elif attribute in ('nodes', '_expressionkeys'):
                        # A group with nodes
                        # delete it and defer until nodes are being added
                        # which will implicitly fill this up
                        # Or _expressionkeys attribute, which will similarly
                        # be rebuilt
                        del newelement[attribute]
                tmpconfig[confarea][element] = newelement
        # We made it through above section without an exception, go ahead and
        # replace
        # Start by erasing the dbm files if present
        for confarea in _config_areas:
            try:
                os.unlink(os.path.join(self._cfgdir, confarea))
            except OSError as e:
                if e.errno == 2:
                    pass
        # Now we have to iterate through each fixed up element, using the
        # set attribute to flesh out inheritence and expressions
        if (not merge) or _cfgstore.get('main', {}).get('idmap', None) is None:
            _cfgstore['main']['idmap'] = {}
        attribmerge = merge if merge else "replace"
        for confarea in _config_areas:
            if not merge or confarea not in self._cfgstore:
                self._cfgstore[confarea] = {}
            if confarea not in tmpconfig:
                continue
            if confarea == 'nodes':
                await self.set_node_attributes(tmpconfig[confarea], True, merge=attribmerge, keydata=keydata, skipped=skipped['nodes'])
            elif confarea == 'nodegroups':
                await self.set_group_attributes(tmpconfig[confarea], True, merge=attribmerge, keydata=keydata, skipped=skipped['nodegroups'])
            elif confarea == 'usergroups':
                if merge:
                    continue
                for usergroup in tmpconfig[confarea]:
                    role = tmpconfig[confarea][usergroup].get('role', 'Administrator')
                    await self.create_usergroup(usergroup, role=role)
            elif confarea == 'users':
                if merge:
                    continue
                for user in tmpconfig[confarea]:
                    ucfg = tmpconfig[confarea][user]
                    uid = ucfg.get('id', None)
                    if uid is not None and not isinstance(uid, str):
                        if isinstance(uid, bytes):
                            uid = uid.decode('utf8')
                        else:
                            uid = uid.encode('utf8')
                    displayname = ucfg.get('displayname', None)
                    role = ucfg.get('role', None)
                    await self.create_user(user, uid=uid, displayname=displayname, role=role)
                    for attrname in ('secret.apikey', 'webauthid', 'authenticators', 'cryptpass'):
                        if attrname in tmpconfig[confarea][user]:
                            self._cfgstore['users'][user][attrname] = tmpconfig[confarea][user][attrname]
                            _mark_dirtykey('users', user, self.tenant)
        if sync:
            self._bg_sync_to_file()

    async def _dump_to_json(self, redact=None):
        """Dump the configuration in json form to output

        password is used to protect the 'secret' attributes in liue of the
        actual in-configuration master key (which will have no clear form
        in the dump

        :param redact: If True, then sensitive password data will be redacted.
                       Other values may be used one day to redact in more
                       complex and interesting ways for non-secret
                       data.

        """
        with open(os.devnull, 'w+') as devnull:
            worker = await asyncio.create_subprocess_exec(
                sys.executable, __file__, '-r' if redact else '',
                        stdin=devnull, stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await worker.communicate()
        return stdout

    def _real_dump_to_json(self, redact=None):
        dumpdata = {}
        for confarea in _config_areas:
            if confarea not in self._cfgstore:
                continue
            dumpdata[confarea] = {}
            for element in self._cfgstore[confarea]:
                dumpdata[confarea][element] = \
                    copy.deepcopy(self._cfgstore[confarea][element])
                for attribute in self._cfgstore[confarea][element]:
                    if 'inheritedfrom' in dumpdata[confarea][element][attribute]:
                        del dumpdata[confarea][element][attribute]
                    elif (attribute == 'cryptpass' or (isinstance(dumpdata[confarea][element][attribute], dict) and
                                  'cryptvalue' in dumpdata[confarea][element][attribute])):
                        if redact is not None:
                            dumpdata[confarea][element][attribute] = '*REDACTED*'
                        else:
                            if attribute == 'cryptpass':
                                target = dumpdata[confarea][element][attribute]
                            else:
                                target = dumpdata[confarea][element][attribute]['cryptvalue']
                            cryptval = []
                            for value in target:
                                cryptval.append(confluent.util.stringify(base64.b64encode(value)))
                            if attribute == 'cryptpass':
                                dumpdata[confarea][element][attribute] = '!'.join(cryptval)
                            else:
                                dumpdata[confarea][element][attribute]['cryptvalue'] = '!'.join(cryptval)
                    elif isinstance(dumpdata[confarea][element][attribute], set):
                        dumpdata[confarea][element][attribute] = \
                            confluent.util.natural_sort(list(dumpdata[confarea][element][attribute]))
        return json.dumps(
            dumpdata, sort_keys=True, indent=4, separators=(',', ': '))



    @classmethod
    def _read_from_path(cls):
        global _cfgstore
        global _txcount
        _cfgstore = {}
        rootpath = cls._cfgdir
        try:
            with open(os.path.join(rootpath, 'transactioncount'), 'rb') as f:
                txbytes = f.read()
                if len(txbytes) == 8:
                    _txcount = struct.unpack('!Q', txbytes)[0]
        except IOError:
            pass
        _load_dict_from_dbm(['collective'], os.path.join(rootpath,
                                                         "collective"))
        _load_dict_from_dbm(['globals'], os.path.join(rootpath, "globals"))
        for confarea in _config_areas:
            _load_dict_from_dbm(['main', confarea], os.path.join(rootpath, confarea))
        try:
            for tenant in os.listdir(os.path.join(rootpath, 'tenants')):
                for confarea in _config_areas:
                    _load_dict_from_dbm(
                        ['main', tenant, confarea],
                        os.path.join(rootpath, tenant, confarea))
        except OSError:
            pass

    @classmethod
    def wait_for_sync(cls, fullsync=False):
        if cls._cfgwriter is not None:
            cls._cfgwriter.join()
        cls._bg_sync_to_file(fullsync)
        if cls._cfgwriter is not None:
            cls._cfgwriter.join()

    @classmethod
    def shutdown(cls):
        if _shutdownhook is not None:
            # The service knows how to stop itself in an orderly way, including
            # flushing configuration, and raising SystemExit from here would go
            # through a running event loop, which asyncio cannot recover from
            _shutdownhook()
            return
        cls.wait_for_sync()
        sys.exit(0)

    @classmethod
    def _bg_sync_to_file(cls, fullsync=False):
        if statelessmode:
            return
        with cls._syncstate:
            isalive = False
            if cls._cfgwriter is not None:
                try:
                    isalive = cls._cfgwriter.isAlive()
                except AttributeError:
                    isalive = cls._cfgwriter.is_alive()
            if (cls._syncrunning and isalive):
                cls._writepending = True
                return
            if cls._syncrunning:  # This suggests an unclean write attempt,
                # do a fullsync as a recovery
                fullsync = True
            cls._syncrunning = True
        # if the thread is exiting, join it to let it close, just in case
        if cls._cfgwriter is not None:
            cls._cfgwriter.join()
        cls._cfgwriter = threading.Thread(target=cls._sync_to_file, args=(fullsync,))
        cls._cfgwriter.start()

    @classmethod
    def _sync_to_file(cls, fullsync=False):
        with _synclock:
            if statelessmode:
                return
            _mkpath(cls._cfgdir)
            with open(os.path.join(cls._cfgdir, 'transactioncount'), 'wb') as f:
                f.write(struct.pack('!Q', _txcount))
            if (fullsync or 'dirtyglobals' in _cfgstore and
                    'globals' in _cfgstore):
                if fullsync:  # globals is not a given to be set..
                    dirtyglobals = _cfgstore['globals']
                else:
                    with _dirtylock:
                        dirtyglobals = copy.deepcopy(_cfgstore['dirtyglobals'])
                        del _cfgstore['dirtyglobals']
                try:
                    globalf = dbm.open(os.path.join(cls._cfgdir, "globals"), 'c', 384)  # 0600
                except dbm.error:
                    if not fullsync:
                        raise
                    os.remove(os.path.join(cls._cfgdir, "globals"))
                    globalf = dbm.open(os.path.join(cls._cfgdir, "globals"), 'c', 384)  # 0600
                try:
                    for globalkey in dirtyglobals:
                        if globalkey in _cfgstore['globals']:
                            globalf[globalkey] = \
                                cPickle.dumps(_cfgstore['globals'][globalkey], protocol=cPickle.HIGHEST_PROTOCOL)
                        else:
                            if globalkey in globalf:
                                del globalf[globalkey]
                finally:
                    globalf.close()
            if fullsync or 'collectivedirty' in _cfgstore:
                if len(_cfgstore.get('collective', ())) > 1:
                    try:
                        collectivef = dbm.open(os.path.join(cls._cfgdir, 'collective'),
                                            'c', 384)
                    except dbm.error:
                        if not fullsync:
                            raise
                        os.remove(os.path.join(cls._cfgdir, 'collective'))
                        collectivef = dbm.open(os.path.join(cls._cfgdir, 'collective'),
                                            'c', 384)
                    try:
                        if fullsync:
                            colls = _cfgstore['collective']
                        else:
                            with _dirtylock:
                                colls = copy.deepcopy(_cfgstore['collectivedirty'])
                                del _cfgstore['collectivedirty']
                        for coll in colls:
                            if coll in _cfgstore['collective']:
                                collectivef[coll] = cPickle.dumps(
                                    _cfgstore['collective'][coll], protocol=cPickle.HIGHEST_PROTOCOL)
                            else:
                                if coll in collectivef:
                                    del collectivef[coll]
                    finally:
                        collectivef.close()
                else:
                    try:
                        os.remove(os.path.join(cls._cfgdir, "collective"))
                    except OSError:
                        pass
            if fullsync:
                pathname = cls._cfgdir
                currdict = _cfgstore['main']
                for category in currdict:
                    _mkpath(pathname)
                    try:
                        dbf = dbm.open(os.path.join(pathname, category), 'c', 384)  # 0600
                    except dbm.error:
                        if not fullsync:
                            raise
                        os.remove(os.path.join(pathname, category))
                        dbf = dbm.open(os.path.join(pathname, category), 'c', 384)  # 0600
                    try:
                        for ck in currdict[category]:
                            dbf[ck] = cPickle.dumps(currdict[category][ck], protocol=cPickle.HIGHEST_PROTOCOL)
                    finally:
                        dbf.close()
            elif 'dirtykeys' in _cfgstore:
                with _dirtylock:
                    currdirt = copy.deepcopy(_cfgstore['dirtykeys'])
                    del _cfgstore['dirtykeys']
                for tenant in currdirt:
                    dkdict = currdirt[tenant]
                    if tenant is None:
                        pathname = cls._cfgdir
                        currdict = _cfgstore['main']
                    else:
                        pathname = os.path.join(cls._cfgdir, 'tenants', tenant)
                        currdict = _cfgstore['tenant'][tenant]
                    for category in dkdict:
                        _mkpath(pathname)
                        try:
                            dbf = dbm.open(os.path.join(pathname, category), 'c', 384)  # 0600
                        except dbm.error:
                            if not fullsync:
                                raise
                            os.remove(os.path.join(pathname, category))
                            dbf = dbm.open(os.path.join(pathname, category), 'c', 384)  # 0600
                        try:
                            for ck in dkdict[category]:
                                if ck not in currdict[category]:
                                    if ck in dbf:
                                        del dbf[ck]
                                else:
                                    dbf[ck] = cPickle.dumps(currdict[category][ck], protocol=cPickle.HIGHEST_PROTOCOL)
                        finally:
                            dbf.close()
        willrun = False
        with cls._syncstate:
            if cls._writepending:
                cls._writepending = False
                willrun = True
            else:
                cls._syncrunning = False
        if willrun:
            return cls._sync_to_file()

    def _recalculate_expressions(self, cfgobj, formatter, node, changeset):
        for key in cfgobj:
            if not isinstance(cfgobj[key], dict):
                continue
            if 'expression' in cfgobj[key]:
                cfgobj[key] = _decode_attribute(key, cfgobj,
                                                formatter=formatter)
                _addchange(changeset, node, key)
            elif ('cryptvalue' not in cfgobj[key] and
                    'value' not in cfgobj[key]):
                # recurse for nested structures, with some hint that
                # it might indeed be a nested structure
                self._recalculate_expressions(cfgobj[key], formatter, node,
                                              changeset)


def _restore_keys(jsond, password, newpassword=None, sync=True):
    # the jsond from the restored file, password (if any) used to protect
    # the file, and newpassword to use, (also check the service.cfg file)
    global _masterkey
    global _masterintegritykey
    if isinstance(jsond, dict):
        keydata = jsond
    else:
        keydata = json.loads(jsond)
    cryptkey = _parse_key(keydata['cryptkey'], password)
    integritykey = None
    if 'integritykey' in keydata:
        integritykey = _parse_key(keydata['integritykey'], password)
    conf.init_config()
    cfg = conf.get_config()
    if cfg.has_option('security', 'externalcfgkey'):
        keyfilename = cfg.get('security', 'externalcfgkey')
        with open(keyfilename, 'r') as keyfile:
            newpassword = keyfile.read()
    set_global('master_privacy_key', _format_key(cryptkey,
                                                 password=newpassword), sync)
    if integritykey:
        set_global('master_integrity_key', _format_key(integritykey,
                                                       password=newpassword), sync)
    _masterkey = cryptkey
    _masterintegritykey = integritykey
    if sync:
        ConfigManager.wait_for_sync()


def _dump_keys(password, dojson=True):
    if _masterkey is None:
        init_masterkey()
    cryptkey = _format_key(_masterkey, password=password)
    if 'passphraseprotected' in cryptkey:
        cryptkey = '!'.join(
            [confluent.util.stringify(base64.b64encode(x))
             for x in cryptkey['passphraseprotected']])
    else:
        cryptkey = '*unencrypted:{0}'.format(confluent.util.stringify(base64.b64encode(
            cryptkey['unencryptedvalue'])))
    keydata = {'cryptkey': cryptkey}
    if _masterintegritykey is not None:
        integritykey = _format_key(_masterintegritykey, password=password)
        if 'passphraseprotected' in integritykey:
            integritykey = '!'.join([confluent.util.stringify(base64.b64encode(x)) for x in
                                        integritykey['passphraseprotected']])
        else:
            integritykey = '*unencrypted:{0}'.format(confluent.util.stringify(base64.b64encode(
                integritykey['unencryptedvalue'])))
        keydata['integritykey'] = integritykey
    if dojson:
        return json.dumps(keydata, sort_keys=True, indent=4, separators=(',', ': '))
    return keydata


# PyYAML implements YAML 1.1 implicit typing, under which hand edited values
# like 'yes', '52:54:00:12:34:56' (sexagesimal), or '2026-07-17' load as bool,
# int, and date rather than str.  Restrict implicit typing to a subset of the
# forms the PyYAML dumper quotes when emitting strings, so ambiguous hand
# edited scalars stay strings and dump/restore round trips stay faithful.
class _RestrictedYamlLoader(yaml.SafeLoader):
    yaml_implicit_resolvers = {
        key: [(tag, regexp) for tag, regexp in resolvers
              if tag.rsplit(':', 1)[-1] not in ('bool', 'int', 'float',
                                                'timestamp')]
        for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

_RestrictedYamlLoader.add_implicit_resolver(
    'tag:yaml.org,2002:bool',
    re.compile(r'^(?:true|True|TRUE|false|False|FALSE)$'),
    list('tTfF'))
_RestrictedYamlLoader.add_implicit_resolver(
    'tag:yaml.org,2002:int',
    re.compile(r'^[-+]?(?:0|[1-9][0-9]*)$'),
    list('-+0123456789'))
_RestrictedYamlLoader.add_implicit_resolver(
    'tag:yaml.org,2002:float',
    re.compile(r'''^(?:[-+]?[0-9]+\.[0-9]*(?:[eE][-+][0-9]+)?
                    |\.[0-9]+(?:[eE][-+][0-9]+)?)$''', re.X),
    list('-+0123456789.'))


_EXCLUSION_PROTECTED_ATTRIBUTES = {
    'nodes': frozenset(('groups', 'id.index')),
    'nodegroups': frozenset(('noderange',)),
}


def _normalize_attribute_exclusions(exclude):
    """Normalize requested attribute patterns."""
    if not exclude:
        return ()
    if isinstance(exclude, str):
        exclude = (exclude,)
    patterns = []
    for pattern in exclude:
        pattern = pattern.strip()
        if pattern:
            patterns.append(pattern)
    return tuple(patterns)


def _attribute_matches_exclusion(attribute, patterns):
    for pattern in patterns:
        if (fnmatch.fnmatch(attribute, pattern)
                or attribute.startswith(pattern + '.')):
            return True
    return False


def _get_validated_config_area(dumpdata, confarea):
    configarea = dumpdata.get(confarea, {})
    if not isinstance(configarea, dict) or not all(
            isinstance(x, dict) for x in configarea.values()):
        raise ValueError(
            "Invalid {0} section in backup: expected an object".format(
                confarea))
    return configarea


def _exclude_node_attributes(jsondata, exclude, check_redacted=False):
    """Remove matching node and node-group attributes from serialized data."""
    patterns = _normalize_attribute_exclusions(exclude)
    if not patterns:
        return confluent.util.stringify(jsondata)
    dumpdata = json.loads(jsondata)
    for confarea in ('nodes', 'nodegroups'):
        protected = _EXCLUSION_PROTECTED_ATTRIBUTES[confarea]
        configarea = _get_validated_config_area(dumpdata, confarea)
        for attributes in configarea.values():
            for attribute in list(attributes):
                if (check_redacted
                        and attributes[attribute] == '*REDACTED*'):
                    raise Exception(
                        "Unable to restore from redacted backup")
                if (attribute not in protected
                        and _attribute_matches_exclusion(attribute, patterns)):
                    del attributes[attribute]
    return json.dumps(
        dumpdata, sort_keys=True, indent=4, separators=(',', ': '))


async def restore_db_from_directory(location, password, merge=False,
                                    skipped=None, fmt='json', exclude=None):
    """Restore database from a directory

    :param location: Directory containing the configuration
    :param password: Password to decrypt sensitive data
    :param merge: If True, merge with existing configuration
    :param skipped: List of elements to skip during restore
    :param fmt: Format of the files ('json' [default] or 'yaml')
    :param exclude: Node attribute patterns to exclude from restore
    """
    if fmt not in ('json', 'yaml'):
        raise ValueError("Format must be 'json' or 'yaml'")

    kdd = None
    try:
        keys_file = os.path.join(location, f'keys.{fmt}')
        with open(keys_file, 'r') as cfgfile:
            keydata = cfgfile.read()
            if fmt == 'json':
                kdd = json.loads(keydata)
            else:
                kdd = yaml.load(keydata, _RestrictedYamlLoader)
                if kdd is None:
                    raise ValueError(f"Invalid or empty YAML content in {keys_file}")

            if merge:
                if 'cryptkey' in kdd:
                    kdd['cryptkey'] = _parse_key(kdd['cryptkey'], password)
                if 'integritykey' in kdd:
                    kdd['integritykey'] = _parse_key(kdd['integritykey'], password)
                else:
                    kdd['integritykey'] = None  # GCM
            else:
                _restore_keys(kdd, password)
                kdd = None
    except IOError as e:
        if e.errno == 2:
            otherfmt = 'json' if fmt == 'yaml' else 'yaml'
            if os.path.exists(os.path.join(location, f'keys.{otherfmt}')):
                raise Exception(
                    f'Cannot find keys.{fmt}, but keys.{otherfmt} '
                    f'exists; this appears to be a {otherfmt} format dump')
            raise Exception("Cannot restore without keys, this may be a "
                            "redacted dump")
    if not merge:
        try:
            globals_file = os.path.join(location, f'globals.{fmt}')
            with open(globals_file, 'r') as globin:
                if fmt == 'json':
                    moreglobals = json.load(globin)
                else:
                    moreglobals = yaml.load(globin, _RestrictedYamlLoader)
                    if moreglobals is None:
                        raise ValueError(f"Invalid or empty YAML content in {globals_file}")

                for globvar in moreglobals:
                    set_global(globvar, moreglobals[globvar])
        except IOError as e:
            if e.errno != 2:
                raise
        try:
            collective_file = os.path.join(location, f'collective.{fmt}')
            with open(collective_file, 'r') as collin:
                if fmt == 'json':
                    collective = json.load(collin)
                else:
                    collective = yaml.load(collin, _RestrictedYamlLoader)
                    if collective is None:
                        raise ValueError(f"Invalid or empty YAML content in {collective_file}")

                _cfgstore['collective'] = {}
                for coll in collective:
                    await add_collective_member(coll, collective[coll]['address'],
                                        collective[coll]['fingerprint'])
        except IOError as e:
            if e.errno != 2:
                raise
    main_file = os.path.join(location, f'main.{fmt}')
    with open(main_file, 'r') as cfgfile:
        cfgdata = cfgfile.read()
        if fmt == 'yaml':
            # Convert YAML to JSON string for _load_from_json
            yaml_data = yaml.load(cfgdata, _RestrictedYamlLoader)
            if yaml_data is None:
                raise ValueError(f"Invalid or empty YAML content in {main_file}")
            cfgdata = json.dumps(yaml_data)
        cfgdata = _exclude_node_attributes(
            cfgdata, exclude, check_redacted=True)
        await ConfigManager(tenant=None)._load_from_json(
            cfgdata, merge=merge, keydata=kdd, skipped=skipped)
    ConfigManager.wait_for_sync(True)

async def dump_db_to_directory(location, password, redact=None, skipkeys=False,
                               fmt='json', exclude=None):
    """Dump database to a directory

    :param location: Directory to store the configuration
    :param password: Password to protect sensitive data
    :param redact: If True, redact sensitive data
    :param skipkeys: If True, skip dumping keys
    :param fmt: Format to use for dumping ('json' [default] or 'yaml')
    :param exclude: Node attribute patterns to exclude from the dump
    """
    if fmt not in ('json', 'yaml'):
        raise ValueError("Format must be 'json' or 'yaml'")

    def writecfg(name, jsondata):
        # jsondata is serialized JSON (str or bytes), written as-is for
        # json format or converted for yaml
        with open(os.path.join(location, f'{name}.{fmt}'), 'w') as cfgfile:
            if fmt == 'json':
                cfgfile.write(confluent.util.stringify(jsondata))
                cfgfile.write('\n')
            else:
                yaml.safe_dump(json.loads(jsondata), cfgfile,
                               default_flow_style=False)

    # Handle keys file
    if not redact and not skipkeys:
        writecfg('keys', _dump_keys(password))
    # Handle main config
    maincfg = await ConfigManager(tenant=None)._dump_to_json(redact=redact)
    writecfg('main', _exclude_node_attributes(maincfg, exclude))
    # Handle collective data
    if 'collective' in _cfgstore:
        writecfg('collective', json.dumps(_cfgstore['collective']))
    # Handle globals
    bkupglobals = get_globals()
    if bkupglobals:
        writecfg('globals', json.dumps(bkupglobals))
    # Handle tenants
    try:
        tenants = os.listdir(os.path.join(ConfigManager._cfgdir, 'tenants'))
    except OSError:
        tenants = []
    for tenant in tenants:
        os.makedirs(os.path.join(location, 'tenants', tenant), exist_ok=True)
        tenant_data = await ConfigManager(tenant=tenant)._dump_to_json(
            redact=redact)
        writecfg(os.path.join('tenants', tenant, 'main'),
                 _exclude_node_attributes(tenant_data, exclude))


def get_globals():
    bkupglobals = {}
    for globvar in _cfgstore['globals']:
        if globvar.endswith('_key'):
            continue
        bkupglobals[globvar] = _cfgstore['globals'][globvar]
    return bkupglobals

def _init_indexes():
    maxidx = get_global('max_node_index')
    if maxidx is not None or 'main' not in _cfgstore:
        return
    maxidx = 1
    maincfgstore = _cfgstore['main']
    nodes_without_index = []
    for node in confluent.util.natural_sort(maincfgstore.get('nodes', {})):
        nidx = maincfgstore['nodes'][node].get('id.index', {}).get('value', None)
        if nidx is not None:
            if nidx >= maxidx:
                maxidx = nidx + 1
        else:
            nodes_without_index.append(node)
    for node in nodes_without_index:
        maincfgstore['nodes'][node]['id.index'] = {'value': maxidx}
        maxidx += 1
        _mark_dirtykey('nodes', node, None)
    set_global('max_node_index', maxidx)
    set_global('free_node_indexes', [])
    ConfigManager._bg_sync_to_file()


def init(stateless=False, cfgdir=None):
    global _cfgstore
    global _ready
    if cfgdir is not None:
        ConfigManager._cfgdir = cfgdir
    if stateless:
        _cfgstore = {}
        return
    try:
        ConfigManager._read_from_path()
    except IOError:
        _cfgstore = {}
    members = list(list_collective())
    if len(members) < 2:
        _init_indexes()
        _ready = True


if __name__ == '__main__':
    redact=None
    if '-r' in sys.argv:
        redact=True
    sys.stdout.write(ConfigManager(None)._real_dump_to_json(redact))
# some unit tests worth implementing:
# set group attribute on lower priority group, result is that node should not
# change
# after that point, then unset on the higher priority group, lower priority
# group should get it then
# rinse and repeat for set on node versus set on group
# clear group attribute and assure than it becomes unset on all nodes
# set various expressions
