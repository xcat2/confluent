# vim: tabstop=4 shiftwidth=4 softtabstop=4

# Copyright 2014 IBM Corporation
# Copyright 2017-2018 Lenovo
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

# This is the common console support for confluent.  It takes over
# whatever filehandle is conversing with the client and starts
# relaying data.  It uses Ctrl-] like telnet for escape back to prompt

# we track nodes that are actively being logged, watched, or have attached
# there should be no more than one handler per node
import asyncio
import codecs
import collections
import confluent.collective.manager as collective
import confluent.config.configmanager as configmodule
import confluent.exceptions as exc
import confluent.interface.console as conapi
import confluent.log as log
import confluent.core as plugin
import confluent.asynctlvdata as tlvdata
import confluent.tasks as tasks
import confluent.util as util
import socket
import random
import struct
import time
import traceback

_handled_consoles = {}

_tracelog = None
_bufferdaemon = None


def chunk_output(output, n):
    for i in range(0, len(output), n):
        yield output[i:i + n]

async def get_buffer_connection():
    out = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    out.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    out.setblocking(False)
    try:
        while True:
            try:
                out.connect("\x00confluent-vtbuffer")
                break
            except BlockingIOError:
                # Too many connections are waiting. vtbufferd may be sending a
                # screen and need us to read it, so do not block here
                await asyncio.sleep(0.01)
    except Exception:
        try:
            out.close()
        except Exception:
            pass
        raise
    return out

async def _ensure_buffer_daemon():
    if _bufferdaemon is not None:
        return await get_buffer_connection()
    global _bufferstartuplock
    if _bufferstartuplock is None:
        _bufferstartuplock = asyncio.Lock()
    async with _bufferstartuplock:
        if _bufferdaemon is not None:
            return await get_buffer_connection()
        tasks.spawn(run_buffer_daemon())
        await asyncio.sleep(0)  # yield control to allow buffer daemon to start
        deadline = time.time() + 0.5
        storedexception = None
        while time.time() < deadline:
            try:
                out = await get_buffer_connection()
                return out
            except Exception as e:
                storedexception = e
                await asyncio.sleep(0.05)  # yield control and retry
                continue
        raise storedexception if storedexception is not None else Exception("Failed to connect to buffer daemon")

async def get_buffer_output(nodename):
    try:
        out = await _ensure_buffer_daemon()
    except Exception:
        return b''
    rdr, writer = await asyncio.open_unix_connection(sock=out)
    if not isinstance(nodename, bytes):
        nodename = nodename.encode('utf8')
    outdata = bytearray()
    writer.write(struct.pack('I', len(nodename)))
    writer.write(nodename)
    await writer.drain()
    while not outdata or outdata[-1]:
        chunk = await rdr.read(128) # os.read(out.fileno(), 128)
        if not chunk:
            raise Exception("bad read")
        outdata.extend(chunk)
    writer.close()
    await writer.wait_closed()
    return bytes(outdata[:-1])


async def send_output(nodename, output):
    try:
        out = await _ensure_buffer_daemon()
    except Exception:
        return
    if not isinstance(nodename, bytes):
        nodename = nodename.encode('utf8')
    # Does not wait unless vtbufferd falls behind. An asyncio stream always
    # waits, which leaves a connection per console open at once, and
    # vtbufferd can only track 2053 of them
    loop = asyncio.get_running_loop()
    with out:
        await loop.sock_sendall(
            out, struct.pack('I', len(nodename) | (1 << 29)) + nodename)
        for chunk in chunk_output(output, 8192):
            await loop.sock_sendall(
                out, struct.pack('I', len(chunk) | (2 << 29)) + chunk)

def _utf8_normalize(data, decoder):
    # first we give the stateful decoder a crack at the byte stream,
    # we may come up empty in the event of a partial multibyte
    try:
        data = decoder.decode(data)
    except UnicodeDecodeError:
        # first order of business is to reset the state of
        # the decoder to a clean one, so we can switch back to utf-8
        # when things change, for example going from an F1 setup menu stuck
        # in the old days to a modern platform using utf-8
        decoder.setstate(codecs.getincrementaldecoder('utf-8')().getstate())
        # Ok, so we have something that is not valid UTF-8,
        # our next stop is to try CP437.  We don't try incremental
        # decode, since cp437 is single byte
        # replace is silly here, since there does not exist invalid c437,
        # but just in case
        data = data.decode('cp437', 'replace')
    # Finally, the low part of ascii is valid utf-8, but we are going to be
    # more interested in the cp437 versions (since this is console *output*
    # not input
    return data.encode('utf-8')


class ConsoleHandler(object):
    _plugin_path = '/nodes/{0}/_console/session'
    _logtobuffer = True
    _genwatchattribs = frozenset(('console.method', 'console.logging',
                                  'collective.manager'))

    def __init__(self, node, configmanager, width=80, height=24):
        self.termprefix = 'c_'
        self.clearpending = False
        self.clearerror = False
        self.initsize = (width, height)
        self._dologging = True
        self._is_local = True
        self._isondemand = False
        self.error = None
        self._retrytime = 0
        self.cfgmgr = configmanager
        self.node = node
        self.connectstate = 'unconnected'
        self._isalive = True
        #self.buffer = pyte.Screen(100, 31)
        #self.termstream = pyte.ByteStream()
        #self.termstream.attach(self.buffer)
        self.livesessions = set([])
        self.utf8decoder = codecs.getincrementaldecoder('utf-8')()
        self.pendingbytes = None
        if self._logtobuffer:
            self.logger = log.Logger(node, console=True,
                                     tenant=configmanager.tenant)
        timestamp = False
        # when reading from log file, we will use wall clock
        # it should usually match walltime.
        self.lasttime = 0
        if timestamp:
            timediff = time.time() - timestamp
            if timediff > 0:
                self.lasttime = util.monotonic_time() - timediff
            else:
                # wall clock has gone backwards, use current time as best
                # guess
                self.lasttime = util.monotonic_time()
        self.reconnect = None
        self.users = {}
        self._attribwatcher = None
        self._console = None
        self.connectionthread = None
        self.send_break = None
        if self._genwatchattribs:
            self._attribwatcher = self.cfgmgr.watch_attributes(
                (self.node,), self._genwatchattribs, self._attribschanged)
        tasks.spawn(self.ondemand_init())

    async def ondemand_init(self):
        await self.clearbuffer()
        await self.check_isondemand()
        if not self._isondemand:
            self.connectstate = 'connecting'
            self._connect()

    def resize(self, width, height):
        return None

    def _get_retry_time(self):
        clustsize = len(self.cfgmgr._cfgstore['nodes'])
        self._retrytime = self._retrytime * 2 + 1
        if self._retrytime > 120:
            self._retrytime = 120
        retrytime = clustsize * 0.05 * self._retrytime
        if retrytime > 120:
            retrytime = 120
        return retrytime + (retrytime * random.random())

    async def feedbuffer(self, data):
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        if self.pendingbytes is not None:
            self.pendingbytes += data
        self.pendingbytes = b''
        nodeid = self.termprefix + self.node
        try:
            await send_output(nodeid, data)
            data = self.pendingbytes
            self.pendingbytes = None
            if data:
                await send_output(nodeid, data)
        except Exception:
            _tracelog.log(traceback.format_exc(), ltype=log.DataTypes.event,
                          event=log.Events.stacktrace)

    async def check_isondemand(self):
        self._dologging = True
        attrvalue = self.cfgmgr.get_node_attributes(
            (self.node,), ('console.logging', 'collective.manager'))
        if self.node not in attrvalue:
            self._isondemand = False
        elif 'console.logging' not in attrvalue[self.node]:
            self._isondemand = False
        else:
            if (attrvalue[self.node]['console.logging']['value'] not in (
                'full', '', 'memory')):
                self._isondemand = True
            if (attrvalue[self.node]['console.logging']['value']) in ('none', 'memory'):
                self._dologging = False
        await self.check_collective(attrvalue)

    async def check_collective(self, attrvalue):
        myc = attrvalue.get(self.node, {}).get('collective.manager', {}).get(
            'value', None)
        if list(configmodule.list_collective()) and not myc:
            self._is_local = False
            await self._detach()
            await self._disconnect()
        if myc and myc != collective.get_myname():
            # Do not do console connect for nodes managed by another
            # confluent collective member
            self._is_local = False
            await self._detach()
            await self._disconnect()
        else:
            self._is_local = True

    def get_buffer_age(self):
        """Return age of buffered data

        Returns age in seconds of the buffered data or
        False in the event of calling before buffered data"""
        if self.lasttime:
            return util.monotonic_time() - self.lasttime
        return False

    async def _attribschanged(self, nodeattribs, configmanager, **kwargs):
        if 'collective.manager' in nodeattribs[self.node]:
            attrval = configmanager.get_node_attributes(self.node,
                                                        'collective.manager')
            await self.check_collective(attrval)
        if 'console.logging' in nodeattribs[self.node]:
            # decide whether logging changes how we react or not
            self._dologging = True
            logvalue = 'full'
            attributevalue = configmanager.get_node_attributes(
                (self.node,), ('console.logging',))
            try:
                logvalue = \
                    attributevalue[self.node]['console.logging']['value']
            except KeyError:
                pass
            if logvalue in ('full', ''):
                # if the *only* thing to change is the log,
                # then let always on handle reconnect if needed,
                # since we want to avoid a senseless disconnect
                # if already connected
                # if other things change, then unconditionally reconnect
                onlylogging = len(nodeattribs[self.node]) == 1
                self._alwayson(doconnect=onlylogging)
                if onlylogging:
                    return
            else:
                await self._ondemand()
                if logvalue in ('none', 'memory'):
                    self._dologging = False
        if not self._isondemand or self.livesessions:
            self._connect()

    def log(self, *args, **kwargs):
        if not self._dologging:
            return
        self.logger.log(*args, **kwargs)

    def _alwayson(self, doconnect=True):
        self._isondemand = False
        if not doconnect:
            return
        if not self._console and not self.connectionthread:
            self._connect()
        else:
            self._console.ping()

    async def clearbuffer(self):
        await self.feedbuffer(
            '\x1bc[No data has been received from the remote console since ' \
            'connecting.  This could\r\nbe due to having the console.logging ' \
            'attribute set to none or interactive,\r\nserial console not '  \
            'being enabled or incorrectly configured in the OS or\r\nfirmware, ' \
            'or the console simply not having any output since last connection]')
        self.clearpending = True

    async def _detach(self):
        for ses in list(self.livesessions):
            await ses.detach()

    async def _disconnect(self):
        if self.connectionthread:
            self.connectionthread.cancel()
            self.connectionthread = None
        # clear the terminal buffer when disconnected
        await self.clearbuffer()
        if self._console:
            self.log(
                logdata='console disconnected', ltype=log.DataTypes.event,
                event=log.Events.consoledisconnect)
            await self._console.close()
            self._console = None
            self.connectstate = 'unconnected'
            await self._send_rcpts({'connectstate': self.connectstate})

    async def _ondemand(self):
        self._isondemand = True
        if not self.livesessions and self._console:
            await self._disconnect()

    def _connect(self):
        if not self._is_local:
            return
        if self.connectionthread:
            self.connectionthread.cancel()
            self.connectionthread = None
        self.connectionthread = tasks.spawn_task(self._connect_backend())

    async def _connect_backend(self):
        if self._console:
            await self._console.close()
            self._console = None
        self.connectstate = 'connecting'
        await self._send_rcpts({'connectstate': self.connectstate})
        if self.reconnect:
            self.reconnect.cancel()
            self.reconnect = None
        strerror = ('The console.method attribute for this node is '
                'not configured,\r\nset it to a valid value for console '
                'function')
        try:
            consoles = await plugin.handle_path(
                    self._plugin_path.format(self.node),
                    "create", self.cfgmgr)
            async for cns in consoles:
                self._console = cns
        except (exc.NotImplementedException, exc.NotFoundException):
            self._console = None
        except exc.ConfluentException as e:
            # expected errors are shown in the console, no trace needed
            strerror = exc.exc_text(e)
            if (e.apierrorcode == 500 and
                    not isinstance(e, exc.LockedCredentials)):
                if _tracelog:
                    _tracelog.log(traceback.format_exc(),
                                  ltype=log.DataTypes.event,
                                  event=log.Events.stacktrace)
                else:
                    print(traceback.format_exc())
        except Exception as e:
            strerror = str(e)
            if _tracelog:
                _tracelog.log(traceback.format_exc(), ltype=log.DataTypes.event,
                              event=log.Events.stacktrace)
            else:
                print(traceback.format_exc())
        if not isinstance(self._console, conapi.Console):
            await self.clearbuffer()
            self.connectstate = 'unconnected'
            self.error = 'misconfigured'
            await self._send_rcpts({'connectstate': self.connectstate,
                              'error': self.error})
            await self.feedbuffer(
                '\x1bc\x1b[2J\x1b[1;1H[{0}]'.format(strerror))
            await self._send_rcpts(
                '\x1bc\x1b[2J\x1b[1;1H[{0}]'.format(strerror))
            self.clearerror = True
            return
        if self.clearerror:
            self.clearerror = False
            await self.clearbuffer()
            await self._send_rcpts(b'\x1bc\x1b[2J\x1b[1;1H')
        self.send_break = self._console.send_break
        self.resize = self._console.resize
        if self._attribwatcher:
            self.cfgmgr.remove_watcher(self._attribwatcher)
            self._attribwatcher = None
        if hasattr(self._console, "configattributes"):
            attribstowatch = self._console.configattributes | self._genwatchattribs
        else:
            attribstowatch = self._genwatchattribs
        if self._genwatchattribs:
            self._attribwatcher = self.cfgmgr.watch_attributes(
                (self.node,), attribstowatch, self._attribschanged)
        try:
            self.resize(width=self.initsize[0], height=self.initsize[1])
            await self._console.connect(self.get_console_output)
        except exc.TargetEndpointBadCredentials:
            await self.clearbuffer()
            self.error = 'badcredentials'
            self.connectstate = 'unconnected'
            await self._send_rcpts({'connectstate': self.connectstate,
                              'error': self.error})
            retrytime = self._get_retry_time()
            if not self.reconnect:
                self.reconnect = tasks.spawn_task_after(retrytime, self._connect)
            return
        except (exc.TargetEndpointUnreachable, socket.gaierror):
            await self.clearbuffer()
            self.error = 'unreachable'
            self.connectstate = 'unconnected'
            await self._send_rcpts({'connectstate': self.connectstate,
                              'error': self.error})
            retrytime = self._get_retry_time()
            if not self.reconnect:
                self.reconnect = tasks.spawn_task_after(retrytime, self._connect)
            return
        except Exception:
            await self.clearbuffer()
            _tracelog.log(traceback.format_exc(), ltype=log.DataTypes.event,
                          event=log.Events.stacktrace)
            self.error = 'unknown'
            self.connectstate = 'unconnected'
            await self._send_rcpts({'connectstate': self.connectstate,
                              'error': self.error})
            retrytime = self._get_retry_time()
            if not self.reconnect:
                self.reconnect = tasks.spawn_task_after(retrytime, self._connect)
            return
        await self._got_connected()

    async def _got_connected(self):
        self.connectstate = 'connected'
        self._retrytime = 0
        self.log(
            logdata='console connected', ltype=log.DataTypes.event,
            event=log.Events.consoleconnect)
        await self._send_rcpts({'connectstate': self.connectstate})

    async def _got_disconnected(self):
        if self.connectstate != 'unconnected':
            await self._console.close()
            self.connectstate = 'unconnected'
            self.log(
                logdata='console disconnected', ltype=log.DataTypes.event,
                event=log.Events.consoledisconnect)
            await self._send_rcpts({'connectstate': self.connectstate})
        if self._isalive:
            self._connect()
        else:
            await self.clearbuffer()

    async def close(self):
        self._isalive = False
        await self._send_rcpts({'deleting': True})
        await self._disconnect()
        if self._console:
            await self._console.close()
            self._console = None
        if self.connectionthread:
            self.connectionthread.cancel()
            self.connectionthread = None
        if self._attribwatcher:
            self.cfgmgr.remove_watcher(self._attribwatcher)
            self._attribwatcher = None

    async def get_console_output(self, data):
        await self._handle_console_output(data)

    async def attachsession(self, session):
        edata = 1
        for currsession in self.livesessions:
            if currsession.username == session.username:
                # indicate that user has multiple connections
                edata = 2
        self.livesessions.add(session)
        self.log(
            logdata=session.username, ltype=log.DataTypes.event,
            event=log.Events.clientconnect, eventdata=edata)
        await self._send_rcpts({'clientcount': len(self.livesessions)})
        if self.connectstate == 'unconnected':
            # if console is not connected, take time to try to assert
            # connectivity now.
            if self.reconnect:
                # cancel an automated retry if one is pending
                self.reconnect.cancel()
                self.reconnect = None
            self.connectstate = 'connecting'
            self._connect()



    async def detachsession(self, session):
        edata = 0
        self.livesessions.discard(session)
        for currsession in self.livesessions:
            if currsession.username == session.username:
                edata += 1
            if edata > 1:  # don't bother counting beyond 2 in the log
                break
        self.log(
            logdata=session.username, ltype=log.DataTypes.event,
            event=log.Events.clientdisconnect, eventdata=edata)
        await self._send_rcpts({'clientcount': len(self.livesessions)})
        if self._isondemand and not self.livesessions:
            await self._disconnect()


    async def reopen(self):
        await self._got_disconnected()

    async def _handle_console_output(self, data):
        if type(data) == int:
            if data == conapi.ConsoleEvent.Disconnect:
                await self._got_disconnected()
            return
        elif data in (b'', u''):
            # ignore empty strings from a cconsole provider
            return
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        eventdata = 0
        # TODO: analyze buffer for registered events, examples:
        #   panics
        #   certificate signing request
        if self.clearpending or self.clearerror:
            self.clearpending = False
            self.clearerror = False
            await self.feedbuffer(b'\x1bc\x1b[2J\x1b[1;1H')
            await self._send_rcpts(b'\x1bc\x1b[2J\x1b[1;1H')
        await self._send_rcpts(_utf8_normalize(data, self.utf8decoder))
        self.log(data, eventdata=eventdata)
        self.lasttime = util.monotonic_time()
        await self.feedbuffer(data)


    async def _send_rcpts(self, data):
        for rcpt in list(self.livesessions):
            try:
                await rcpt.data_handler(data)
            except exc.Disconnect:
                await rcpt.destroy()
            except Exception as e:  # No matter the reason, advance to next recipient
                print(repr(e))
                _tracelog.log(traceback.format_exc(), ltype=log.DataTypes.event,
                          event=log.Events.stacktrace)

    async def get_recent(self):
        """Retrieve 'recent' data

        Replay data in the intent to perhaps reproduce the display.
        """
        # For now, just try to seek back in buffer to find a clear screen
        # If that fails, just return buffer
        # a scheme always tracking the last clear screen would be too costly
        connstate = {
            'connectstate': self.connectstate,
            'clientcount': len(self.livesessions),
        }
        nodeid = self.termprefix + self.node
        retdata = await get_buffer_output(nodeid)
        return retdata, connstate

    async def write(self, data):
        if self.connectstate == 'connected':
            try:
                if isinstance(data, str) and not isinstance(data, bytes):
                    data = data.encode('utf-8')
                await self._console.write(data)
            except Exception:
                _tracelog.log(traceback.format_exc(), ltype=log.DataTypes.event,
                              event=log.Events.stacktrace)
                await self._got_disconnected()


async def disconnect_node(node, configmanager):
    consk = (node, configmanager.tenant)
    if consk in _handled_consoles:
        await _handled_consoles[consk].close()
        del _handled_consoles[consk]


def _nodechange(added, deleting, renamed, configmanager):
    async def _replace_node(old, new, cfm):
        await disconnect_node(old, cfm)
        await connect_node(new, cfm)
    for node in deleting:
        tasks.spawn(disconnect_node(node, configmanager))
    for node in renamed:
        tasks.spawn(_replace_node(node, renamed[node], configmanager))
    for node in added:
        tasks.spawn(connect_node(node, configmanager))


async def _start_tenant_sessions(cfm):
    nodeattrs = cfm.get_node_attributes(cfm.list_nodes(), 'collective.manager')
    for node in nodeattrs:
        manager = nodeattrs[node].get('collective.manager', {}).get('value',
                                                                    None)
        if manager and collective.get_myname() != manager:
            continue
        try:
            await connect_node(node, cfm)
        except:
            _tracelog.log(traceback.format_exc(), ltype=log.DataTypes.event,
                          event=log.Events.stacktrace)
    cfm.watch_nodecollection(_nodechange)

running = True

async def run_buffer_daemon():
    global _bufferdaemon
    if _bufferdaemon is not None:
        return
    _bufferdaemon = True
    try:
        while running:
            minrestarttime = time.time() + 30
            _bufferdaemon = await asyncio.subprocess.create_subprocess_exec(
                '/opt/confluent/bin/vtbufferd', 'confluent-vtbuffer')
            await _bufferdaemon.wait()
            if time.time() < minrestarttime:
                await asyncio.sleep(minrestarttime - time.time())
    finally:
        _bufferdaemon = None

_bufferstartuplock = None
async def initialize():
    global _tracelog
    _tracelog = log.Logger('trace')
    #_bufferdaemon = await asyncio.subprocess.create_subprocess_exec(
    #    '/opt/confluent/bin/vtbufferd', 'confluent-vtbuffer')
    #_bufferdaemon = subprocess.Popen(
    #    ['/opt/confluent/bin/vtbufferd', 'confluent-vtbuffer'], bufsize=0, stdin=subprocess.DEVNULL,
    #    stdout=subprocess.DEVNULL)


async def start_console_sessions():
    await configmodule.hook_new_configmanagers(_start_tenant_sessions)


async def connect_node(node, configmanager, username=None, direct=True, width=80,
                 height=24):
    attrval = configmanager.get_node_attributes(node, 'collective.manager')
    myc = attrval.get(node, {}).get('collective.manager', {}).get(
        'value', None)
    myname = collective.get_myname()
    if myc and myc != collective.get_myname() and direct:
        minfo = configmodule.get_collective_member(myc)
        if not minfo:
            raise Exception('Unable to get collective member for {}'.format(node))
        return ProxyConsole(node, minfo, myname, configmanager, username,
                            width, height)
    consk = (node, configmanager.tenant)
    if consk not in _handled_consoles:
        _handled_consoles[consk] = ConsoleHandler(node, configmanager, width,
                                                  height)
    return _handled_consoles[consk]

# A stub console handler that just passes through to a remote confluent
# collective member.  It can skip the multi-session sharing as that is handled
# remotely
class ProxyConsole(object):
    _genwatchattribs = frozenset(('collective.manager',))

    def __init__(self, node, managerinfo, myname, configmanager, user, width,
                 height):
        self.skipreplay = True
        self.initsize = (width, height)
        self.managerinfo = managerinfo
        self.myname = myname
        self.cfm = configmanager
        self.node = node
        self.user = user
        self.remote = None
        self.clisession = None
        self._attribwatcher = configmanager.watch_attributes(
            (self.node,), self._genwatchattribs, self._attribschanged)


    def _attribschanged(self, nodeattribs, configmanager, **kwargs):
        if self.clisession:
            tasks.spawn(self.clisession.detach())
            self.clisession = None

    async def relay_data(self):
        data = await tlvdata.recv(self.remote)
        while data:
            await self.data_handler(data)
            data = await tlvdata.recv(self.remote)
        self.remote[1].close()

    def get_buffer_age(self):
        # the server sends a buffer age if appropriate, no need to handle
        # it explicitly in the proxy instance
        return False

    async def get_recent(self):
        # Again, delegate this to the remote collective member
        self.skipreplay = False
        return b''

    async def write(self, data):
        # Relay data to the collective manager
        try:
            await tlvdata.send(self.remote, data)
        except Exception as e:
            print(repr(e))
            raise
            if self.clisession:
                await self.clisession.detach()
            self.clisession = None


    async def attachsession(self, session):
        self.clisession = session
        self.data_handler = session.data_handler
        termreq = {
            'proxyconsole': {
                'name': self.myname,
                'user': self.user,
                'tenant': self.cfm.tenant,
                'node': self.node,
                'skipreplay': self.skipreplay,
                'width': self.initsize[0],
                'height': self.initsize[1],
                #TODO(jjohnson2): declare myself as a proxy,
                #facilitate redirect rather than relay on manager change
            },
        }
        try:
            remote = await collective.connect_to_collective(None, self.managerinfo['address'])
        except Exception:
            if _tracelog:
                _tracelog.log(traceback.format_exc(), ltype=log.DataTypes.event, event=log.Events.stacktrace)
            await asyncio.sleep(3)
            if self.clisession:
                await self.clisession.detach(False)
            await self.detachsession(None)
            return
        await tlvdata.recv(remote)
        await tlvdata.recv(remote)
        await tlvdata.send(remote, termreq)
        self.remote = remote
        tasks.spawn(self.relay_data())

    async def detachsession(self, session):
        if self._attribwatcher is not None:
            self.cfm.remove_watcher(self._attribwatcher)
            self._attribwatcher = None
        if self.remote:
            try:
                await tlvdata.send(self.remote, {'operation': 'stop'})
            except Exception:
                pass
        self.clisession = None

    async def send_break(self):
        await tlvdata.send(self.remote, {'operation': 'break'})

    async def reopen(self):
        await tlvdata.send(self.remote, {'operation': 'reopen'})

    def resize(self, width, height):
        tasks.spawn(tlvdata.send(self.remote, {'operation': 'resize', 'width': width,
                                              'height': height}))


# this represents some api view of a console handler.  This handles things like
# holding the caller specific queue data, for example, when http api should be
# sending data, but there is no outstanding POST request to hold it,
# this object has the job of holding the data


class ConsoleSession(object):
    """Create a new socket to converse with node console

    This object provides a filehandle that can be read/written
    too in a normal fashion and the concurrency, logging, and
    event watching will all be handled seamlessly

    :param node: Name of the node for which this session will be created
    :param configmanager: A configuration manager object for current context
    :param username: Username for which this session object will operate
    :param datacallback: An asynchronous data handler, to be called when data
                         is available.
    :param skipreplay: If true, will skip the attempt to redraw the screen
    """

    @classmethod
    async def create(cls, node, configmanager, username, datacallback=None,
                 skipreplay=False, direct=True, width=80, height=24, sessionid=None):
        self = cls()
        self.sessionid = sessionid
        self.registered = False
        self.tenant = configmanager.tenant
        if not configmanager.is_node(node):
            raise exc.NotFoundException("Invalid node")
        self.username = username
        self.node = node
        self.configmanager = configmanager
        self.direct = direct  # true if client is directly connected versus
                              # relay
        self.width = width
        self.height = height
        await self.connect_session()
        self.registered = True
        self._evt = None
        self.node = node
        self.write = self.conshdl.write
        tasks.spawn(self.delayinit(datacallback, skipreplay))
        return self

    async def delayinit(self, datacallback, skipreplay):
        if datacallback is None:
            self.reaper = tasks.spawn_task_after(15, self.destroy)
            self.databuffer = collections.deque([])
            self.data_handler = self.got_data
            if not skipreplay:
                self.databuffer.extend(await self.conshdl.get_recent())
        else:
            self.data_handler = datacallback
            if not skipreplay:
                for recdata in await self.conshdl.get_recent():
                    if recdata:
                        await datacallback(recdata)
        await self.conshdl.attachsession(self)


    async def connect_session(self):
        """Connect to the appropriate backend handler

        This is not intended to be called by your usual consumer,
        it is a hook for confluent to abstract the concept of a terminal
        between console and shell.
        """
        self.conshdl = await connect_node(self.node, self.configmanager,
                                    self.username, self.direct, self.width,
                                    self.height)
    async def send_break(self):
        """Send break to remote system
        """
        await self.conshdl.send_break()

    def resize(self, width, height):
        self.conshdl.resize(width, height)

    def get_buffer_age(self):
        """Get the age in seconds of the buffered data

        Returns False if no data buffered yet"""
        return self.conshdl.get_buffer_age()

    async def reopen(self):
        """Reopen the session

        This can be useful if there is suspicion that the remote console is
        dead.  Note that developers should consider need for this a bug unless
        there really is some fundamental, unavoidable limitation regarding
        automatically detecting an unusable console in the underlying
        technology that cannot be unambiguously autodetected.
        """
        await self.conshdl.reopen()

    async def destroy(self):
        if self.registered:
            await self.conshdl.detachsession(self)
        if self._evt:
            self._evt.send()
        self._evt = None
        self.reghdl = None

    async def detach(self, reattach=True):
        """Handler for the console handler to detach so it can reattach,
        currently to facilitate changing from one collective.manager to
        another

        :return:
        """
        await self.conshdl.detachsession(self)
        if reattach:
            await self.connect_session()
            await self.conshdl.attachsession(self)
            self.write = self.conshdl.write

    async def got_data(self, data):
        """Receive data from console and buffer

        If the caller does not provide a callback and instead will be polling
        for data, we must maintain data in a buffer until retrieved.  This is
        an internal function used as a means to convert the async behavior to
        polling for consumers that cannot do the async behavior.
        """
        self.databuffer.append(data)
        if self._evt:
            self._evt.send()
            self._evt = None
