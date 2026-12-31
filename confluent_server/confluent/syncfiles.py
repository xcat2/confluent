# vim: tabstop=4 shiftwidth=4 softtabstop=4

# Copyright 2021 Lenovo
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

import asyncio
import glob
import os
import subprocess
import shutil
import tempfile
import confluent.features as features
import confluent.sshutil as sshutil
import confluent.util as util
import confluent.noderange as noderange
import confluent.tasks as tasks
import pwd
import grp
import sys

def mkdirp(path):
    try:
        os.makedirs(path)
    except OSError as e:
        if e.errno != 17:
            raise

def get_entries(filename):
    secname = 'REPLACE:'
    filename = filename.strip()
    if filename[-1] == '>':
        filename = filename[:-1]
    with open(filename, 'r') as slfile:
        slist = slfile.read()
    entries = slist.split('\n')
    for ent in entries:
        ent = ent.split('#', 1)[0].strip()
        if not ent:
            continue
        if ent in ('APPENDONCE:', 'MERGE:', 'REPLACE:'):
            secname = ent
        if ent[0] == '<':
            subfilename = ent[1:]
            if subfilename[-1] == '>':
                subfilename = subfilename[:-1]
            if subfilename[0] != '/':
                subfilename = os.path.join(os.path.dirname(filename), subfilename)
            for subent in get_entries(subfilename):
                yield subent
            yield secname
        else:
            yield ent

class SyncList(object):
    # basedir resolves relative sources, as in the syncfiles of features
    def __init__(self, filename, nodename, cfg, basedir=None):
        self.filename = filename
        self.entries = []
        section = 'REPLACE'
        for ent in get_entries(filename):
            try:
                cmtidx = ent.index('#')
                ent = ent[:cmtidx]
            except ValueError:
                pass
            for special in '$%^&|{}':
                if special in ent:
                    raise Exception(
                        'Special character "{}" reserved for future use'.format(special))
            ent = ent.strip()
            if not ent:
                continue
            if ent[-1] == ':':
                section = ent[:-1]
                if section not in ('REPLACE', 'MERGE', 'APPENDONCE'):
                    raise Exception('Section "{}" is not currently supported in syncfiles'.format(ent[:-1]))
                continue
            if '->' in ent:
                k, v = ent.split('->')
                k = k.strip()
                v = v.strip()
                if ':' in v:
                    nr, v = v.split(':', 1)
                    try:
                        for candidate in noderange.NodeRange(nr, cfg).nodes:
                            if candidate == nodename:
                                break
                        else:
                            continue
                    except Exception as e:
                        raise Exception('Error on syncfile line "{}": {}'.format(ent, str(e)))
                optparts = v.split()
                v = optparts[0]
                optparts = optparts[1:]
            else:
                kparts = []
                optparts = []
                currparts = kparts
                for part in ent.split():
                    if part[0] == '(':
                        currparts = optparts
                    currparts.append(part)
                k = ' '.join(kparts)
                v = None
            if basedir:
                sources = []
                for src in k.split():
                    if not os.path.isabs(src):
                        if v is None:
                            raise Exception(
                                'Relative source "{}" in {} needs "-> destination"'.format(src, filename))
                        src = os.path.join(basedir, src)
                    sources.append(src)
                k = ' '.join(sources)
            entopts = {}
            if optparts:
                if optparts[0][0] != '(' or optparts[-1][-1] != ')':
                    raise Exception("Unsupported syntax in syncfile: " + ent)
                opts = ','.join(optparts)
                opts = opts[1:-1]
                for opt in opts.split(','):
                    optname, optval = opt.split('=')
                    if optname == 'owner':
                        try:
                            uid = pwd.getpwnam(optval).pw_uid
                        except KeyError:
                            try:
                                uid = int(optval)
                                optval = None
                            except ValueError:
                                uid = None
                        if optval:
                            optval = {'name': optval}
                        else:
                            optval = {}
                        if uid is not None:
                            optval['id'] = uid
                    elif optname == 'group':
                        try:
                            gid = grp.getgrnam(optval).gr_gid
                        except KeyError:
                            try:
                                gid = int(optval)
                                optval = None
                            except ValueError:
                                gid = None
                        if optval:
                            optval = {'name': optval}
                        else:
                            optval = {}
                        if gid is not None:
                            optval['id'] = gid
                    if optval:
                        entopts[optname] = optval
            self.entries.append((section, k, v, entopts))


def plan_syncfiles(res, nodename, cfg):
    """Keep the profile and each feature's syncfiles in resolution order."""
    sources = []
    if res.profile:
        sources.append((os.path.join(features.PROFILEDIR, res.profile, 'syncfiles'), None))
    for name, _ in res.active:
        featdir = os.path.join(features.PRIVATEDIR, name)
        sources.append((os.path.join(featdir, 'syncfiles'), os.path.join(featdir, 'files')))
    lists = []
    for filename, basedir in sources:
        if not os.path.exists(filename):
            continue
        try:
            lists.append(SyncList(filename, nodename, cfg, basedir))
        except Exception as e:
            if basedir is None:  # the profile, as before features
                raise
            raise features.FeatureError('{}: {}'.format(filename, e))
    return lists


def stage_lists(lists, targdir, suffixes, correctionlist):
    options = {}
    seen = {}
    combined = set()
    for sl in lists:
        listopts = {}
        for section, entry, dst, opts in sl.entries:
            root = targdir
            if section != 'REPLACE':
                if section.lower() not in suffixes:
                    continue
                root = os.path.join(targdir, suffixes[section.lower()].lstrip('/'))
            for source, target, fileopts in expand_entry(entry, dst, opts):
                # Only a replacement discards options of earlier lists. A
                # repeated merge or append can override options without
                # adding data.
                if fileopts:
                    listopts[target] = fileopts
                elif section == 'REPLACE':
                    options.pop(target, None)
                dest = os.path.join(root, target.lstrip('/'))
                if os.path.isdir(source):
                    mkdirp(dest)
                    correctionlist.append((source, dest, os.stat(source)))
                    continue
                if len(lists) > 1:
                    # Preserve existing combinations within a single list.
                    # Check all of its sections when a later list overlaps.
                    previous = seen.setdefault(target, {})
                    for (mode, oldsrc), origin in previous.items():
                        if origin == sl.filename:
                            continue
                        if mode != section or (mode == 'APPENDONCE' and oldsrc != source):
                            raise features.FeatureError(
                                '{}: conflicting {} in {} and {} in {}'.format(
                                    target, mode, origin, section, sl.filename))
                    # A repeated entry must not hide an earlier list's section.
                    key = (section, source if section == 'APPENDONCE' else None)
                    previous.setdefault(key, sl.filename)
                if section != 'REPLACE':
                    key = (section, source, target)
                    if key in combined:
                        continue
                    combined.add(key)
                stage_file(source, dest, section != 'REPLACE')
        options.update(listopts)
    return options


async def sync_list_to_node(lists, node, suffixes, peerip=None):
    targdir = tempfile.mkdtemp('.syncto{}'.format(node))
    output = ''
    correctionlist = []
    try:
        options = stage_lists(lists, targdir, suffixes, correctionlist)
        # Correct each directory once: utime after chown needs CAP_FOWNER
        corrections = {}
        for source, destination, srcstat in correctionlist:
            corrections[os.path.normpath(destination)] = (source, srcstat)
        for destination, (source, srcstat) in corrections.items():
            shutil.copystat(source, destination)
            try:
                os.chown(destination, srcstat.st_uid, srcstat.st_gid)
            except OSError:  # lacking CAP_CHOWN, leave it owned by daemon
                pass
        filelist = []
        for root, dirs, files in os.walk(targdir):
            if not dirs and not files and root != targdir:
                # otherwise empty directories have to be named to be synced
                filelist.append(os.path.relpath(root, targdir))
            for filename in files:
                filelist.append(
                    os.path.relpath(os.path.join(root, filename), targdir))
        await sshutil.prep_ssh_key('/etc/confluent/ssh/automation')
        targip = node
        if peerip:
            targip = peerip
        # Naming every file (--files-from implies --relative) together with
        # --no-implied-dirs confines the preservation flags to the content
        # actually being synchronized. Without it, the parent directories
        # traversed on the way get the attributes of the staging copy, which
        # is what forced preservation to be rolled back in the past.
        output, stderr = await util.check_output(
            'rsync', '-vLpgotDA', '--no-implied-dirs', '--files-from=-',
            # notice a node that was reset mid sync, else ssh waits for hours
            '-e', 'ssh -o ServerAliveInterval=15 -o ServerAliveCountMax=4',
            # content out of confluent's own storage is owned by the account
            # the daemon runs as, which normally does not exist on the node
            # and would arrive as a meaningless numeric id; every other owner
            # is still matched by name as usual
            '--usermap={}:root'.format(os.getuid()),
            '--groupmap={}:root'.format(os.getgid()),
            targdir + '/', 'root@[{}]:/'.format(targip),
            input=''.join([x + '\n' for x in filelist]).encode('utf8'))
    except subprocess.CalledProcessError as e:
        unreadablefiles = []
        for root, dirnames, filenames in os.walk(targdir):
            for filename in filenames:
                filename = os.path.join(root, filename)
                try:
                    with open(filename, 'r') as _:
                        pass
                except OSError:
                    unreadablefiles.append(filename.replace(targdir, ''))
        if unreadablefiles:
            raise Exception("Syncing failed due to unreadable files: " + ','.join(unreadablefiles))
        elif hasattr(e, 'stderr') and e.stderr and b'Permission denied, please try again.' in e.stderr:
            raise Exception('Syncing failed due to authentication error, is the confluent automation key not set up (osdeploy initialize -a) or is there some process replacing authorized_keys on the host?')
        elif hasattr(e, 'stderr') and e.stderr:
            sys.stderr.write(e.stderr.decode('utf8'))
            raise
        else:
            raise
    finally:
        for root, dirnames, filenames in os.walk(targdir):
            os.chown(root, os.getuid(), -1)
            # copystat may have dropped owner write
            os.chmod(root, 0o700)
        shutil.rmtree(targdir)
    if not isinstance(output, str):
        output = output.decode('utf8')
    retval = {
        'options': options,
        'output': output,
    }
    return retval # need dictionary with output and options

def expand_entry(ent, dst, opts):
    """Yield source, absolute node destination and options for each path."""
    everyfent = []
    allfents = ent.split()
    for tmpent in allfents:
        fents = glob.glob(tmpent) # TODO: recursive globbing?
        if not fents:
            raise Exception('No matching files for "{}"'.format(tmpent))
        everyfent.extend(fents)
    if not everyfent:
        raise Exception('No matching files for "{}"'.format(ent))
    if dst is not None and len(everyfent) > 1 and not dst.endswith('/'):
        raise Exception(
            'Multiple files match {}, {} needs a trailing slash to indicate a directory'.format(ent, dst))
    for source in everyfent:
        # Without an arrow each match keeps its own path, including directories.
        target = source if dst is None else dst
        if dst is not None and dst.endswith('/') and not os.path.isdir(source):
            target = os.path.join(dst, os.path.basename(source))
        target = os.path.normpath('/' + target.lstrip('/'))
        yield from expand_tree(source, target, opts)


def expand_tree(source, target, opts):
    yield source, target, opts
    if os.path.isdir(source):
        # Options on a directory apply to the directory itself.
        for child in os.listdir(source):
            yield from expand_tree(os.path.join(source, child),
                                   os.path.join(target, child), {})


def stage_file(source, destination, appendexist):
    mkdirp(os.path.dirname(destination))
    if appendexist and os.path.exists(destination):
        tmphdl, tmpnam = tempfile.mkstemp()
        try:
            shutil.copy(destination, tmpnam)
        finally:
            os.close(tmphdl)
        os.remove(destination)
        with open(destination, 'w') as realdest:
            with open(tmpnam) as olddest:
                realdest.write(olddest.read())
            with open(source) as sourcedata:
                realdest.write(sourcedata.read())
        os.remove(tmpnam)
    else:
        if os.path.islink(destination):
            os.remove(destination)
        os.symlink(source, destination)


syncrunners = {}
cleaner = None

def start_syncfiles(nodename, cfg, suffixes, principals, res):
    global cleaner
    peerip = None
    if 'myips' in suffixes:
        targips = suffixes['myips']
        del suffixes['myips']
        for targip in targips:
            if targip in principals:
                peerip = targip
                break
    deployinfo = cfg.get_node_attributes(
        nodename, ('deployment.*',))
    deployinfo = deployinfo.get(nodename, {})
    profile = deployinfo.get(
        'deployment.pendingprofile', {}).get('value', '')
    if not profile:
        profile = deployinfo.get(
        'deployment.stagedprofile', {}).get('value', '')
    if not profile:
        profile = deployinfo.get(
        'deployment.profile', {}).get('value', '')
    if not profile:
        raise Exception('Cannot perform syncfiles without profile assigned')
    try:
        lists = plan_syncfiles(res, nodename, cfg)
    except features.FeatureError as e:
        return fail_syncfiles(nodename, str(e))
    if not lists:
        return 200, 'OK', 'No synclist'  # not running
    if not any(sl.entries for sl in lists):
        return 200, 'OK', 'Empty synclist'  # the synclist has no actual entries
    if not shutil.which('rsync'):
        return 500, 'Error', (
            'File synchronization requires rsync. '
            'Install rsync on the Confluent server and retry.')
    if nodename in syncrunners:
        if syncrunners[nodename].done():
            try:
                syncrunners[nodename].result()
            except Exception as e:
                print(repr(e))
            del syncrunners[nodename]
        else:
            return 503, 'Synchronization already in progress', 'Synchronization already in progress for {}'.format(nodename)
    syncrunners[nodename] = tasks.spawn(
        sync_list_to_node(lists, nodename, suffixes, peerip))
    if not cleaner:
        cleaner = tasks.spawn(cleanit())
    return 202,'Queued', 'Background synchronization initiated'  # backgrounded


def fail_syncfiles(nodename, msg):
    # Queue a failed result for the node to poll: syncfileclient, also that
    # of older profiles, stops on it, while it retries a rejected request
    if nodename in syncrunners and not syncrunners[nodename].done():
        return 503, 'Synchronization already in progress', 'Synchronization already in progress for {}'.format(nodename)
    failed = asyncio.get_event_loop().create_future()
    failed.set_exception(Exception(msg))
    syncrunners[nodename] = failed
    return 202, 'Queued', 'Background synchronization initiated'


async def cleanit():
    toreap = {}
    while True:
        for nn in list(syncrunners):
            if syncrunners[nn].done():
                if nn in toreap:
                    try:
                        syncrunners[nn].result()
                    except Exception as e:
                        print(repr(e))
                        pass
                    del syncrunners[nn]
                    del toreap[nn]
                else:
                    toreap[nn] = 1
            elif nn in toreap:
                del toreap[nn]
        await asyncio.sleep(30)


def get_syncresult(nodename):
    if nodename not in syncrunners:
        return 204, 'Not Running', ''
    if not syncrunners[nodename].done():
        return 200, 'OK', ''
    try:
        result = syncrunners[nodename].result()
    except Exception as e:
        # Report the failure rather than a success with no payload.
        print(repr(e))
        del syncrunners[nodename]
        return 500, 'Error', {'error': str(e)}
    del syncrunners[nodename]
    return 200, 'OK', result
