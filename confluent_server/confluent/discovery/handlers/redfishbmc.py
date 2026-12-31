# Copyright 2024 Lenovo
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
import confluent.discovery.handlers.generic as generic
import confluent.exceptions as exc
import confluent.netutil as netutil
import confluent.util as util
import json


import aiohmi.util.webclient as webclient


async def get_host_interface_urls(wc, mginfo):
    returls = []
    hifurl = mginfo.get('HostInterfaces', {}).get('@odata.id', None)
    if not hifurl:
        return []
    hifinfo = await wc.grab_json_response(hifurl)
    hifurls = hifinfo.get('Members', [])
    for hifurl in hifurls:
        hifurl = hifurl['@odata.id']
        hifinfo = await wc.grab_json_response(hifurl)
        acturl = hifinfo.get('ManagerEthernetInterface', {}).get('@odata.id', None)
        if acturl:
            returls.append(acturl)
    return returls


class NodeHandler(generic.NodeHandler):
    devname = 'BMC'

    def __init__(self, info, configmanager):
        self.trieddefault = None
        self.targuser = None
        self.curruser = None
        self.currpass = None
        self.targpass = None
        self.nodename = None
        self.csrftok = None
        self.channel = None
        self.atdefault = True
        self._srvroot = None
        self._mgrinfo = None
        self.defuser = None
        self.defpass = None
        super(NodeHandler, self).__init__(info, configmanager)

    async def srvroot(self, wc):
        if not self._srvroot:
            srvroot, status = await wc.grab_json_response_with_status('/redfish/v1/')
            if status == 200:
                self._srvroot = srvroot
        return self._srvroot

    def is_current_connection(self, nicinfo):
        currip = self.ipaddr.replace('[', '').replace(']', '').split('%', 1)[0]
        if ':' in currip:
            for candidate in nicinfo.get('IPv6Addresses', []):
                candip = candidate.get('Address', None)
                if candip == currip:
                    return True
            return False
        else:
            for candidate in nicinfo.get('IPv4Addresses', []):
                candip = candidate.get('Address', None)
                if candip == currip:
                    return True
            return False

    async def get_manager_url(self, wc):
        mgrs = (await self.srvroot(wc)).get('Managers', {}).get('@odata.id', None)
        if not mgrs:
            raise Exception("No Managers resource on BMC")
        rsp = await wc.grab_json_response(mgrs)
        if len(rsp.get('Members', [])) != 1:
            for member in rsp.get('Members', []):
                mgrurl = member.get('@odata.id', None)
                if not mgrurl:
                    continue
                mginfo = await wc.grab_json_response(mgrurl)
                if 'EthernetInterfaces' not in mginfo:
                    continue
                niclist = await wc.grab_json_response(mginfo['EthernetInterfaces']['@odata.id'])
                for nic in niclist.get('Members', []):
                    nicurl = nic.get('@odata.id', None)
                    if not nicurl:
                        continue
                    nicinfo = await wc.grab_json_response(nicurl)
                    if self.is_current_connection(nicinfo):
                        return mgrurl
            raise Exception("Can not handle multiple Managers")
        mgrurl = rsp['Members'][0]['@odata.id']
        return mgrurl

    async def mgrinfo(self, wc):
        if not self._mgrinfo:
            self._mgrinfo = await wc.grab_json_response(await self.get_manager_url(wc))
        return self._mgrinfo


    def get_firmware_default_account_info(self):
        raise Exception('secret.initialhardwaremanagementuser and secret.initialhardwaremanagementpassword must be set')

    async def scan(self):
        await self.get_https_cert()
        c = webclient.WebConnection(self.ipaddr, 443, verifycallback=self.validate_cert)
        i = await c.grab_json_response('/redfish/v1/')
        uuid = i.get('UUID', None)
        if uuid and len(uuid) == 32:
            uuid = '{}-{}-{}-{}-{}'.format(uuid[0:8], uuid[8:12], uuid[12:16], uuid[16:20], uuid[20:32])
        if uuid:
            self.info['uuid'] = uuid.lower()

    async def enable_ipmi(self, wc):
        mgrinfo = await self.mgrinfo(wc)
        npu =mgrinfo.get(
            'NetworkProtocol', {}).get('@odata.id', None)
        if not npu:
            raise Exception('Cannot enable IPMI, no NetworkProtocol on BMC')
        npi = await wc.grab_json_response(npu)
        if not npi.get('IPMI', {}).get('ProtocolEnabled'):
            wc.set_header('If-Match', '*')
            await wc.grab_json_response_with_status(
                npu, {'IPMI': {'ProtocolEnabled': True}}, method='PATCH')
        acctinfo = await wc.grab_json_response_with_status(
            await self.target_account_url(wc))
        acctinfo = acctinfo[0]
        actypes = acctinfo['AccountTypes']
        candidates = acctinfo.get('AccountTypes@Redfish.AllowableValues', [])
        if 'IPMI' not in actypes and 'IPMI' in candidates:
            actypes.append('IPMI')
            acctupd = {
                'AccountTypes': actypes,
                'Password': self.currpass,
                }
            await wc.grab_json_response_with_status(
                await self.target_account_url(wc), acctupd, method='PATCH')

    async def _get_wc(self):
        await self.get_https_cert()
        wc = webclient.WebConnection(self.ipaddr, 443, verifycallback=self.validate_cert)
        wc.set_basic_credentials(self.targuser, self.targpass)
        wc.set_header('Content-Type', 'application/json')
        wc.set_header('Accept', 'application/json')
        wc.set_header('Host', 'credible-bmc')
        rsp, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
        if status >= 200 and status < 300:
            self.trieddefault = True
            self.curruser = self.targuser
            self.currpass = self.targpass
            return wc
        if not self.trieddefault:
            defuser, defpass = self.defuser, self.defpass
            wc.set_basic_credentials(defuser, defpass)
            rsp, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
            if status == 403:
                self.trieddefault = True
                chgurl = None
                rsp = json.loads(rsp)
                currerr = rsp.get('error', {})
                ecode = currerr.get('code', None)
                if not ecode:
                    for msg in rsp['@Message.ExtendedInfo']:
                        if 'PasswordChangeRequired' in msg['MessageId']:
                            chgurl = msg['MessageArgs'][0]
                            break
                    else:
                        raise Exception("Failed to ascertain login failure reason")
                elif ecode.endswith('PasswordChangeRequired'):
                    for einfo in currerr.get('@Message.ExtendedInfo', []):
                        if einfo.get('MessageId', None).endswith('PasswordChangeRequired'):
                            for msgarg in einfo.get('MessageArgs'):
                                chgurl = msgarg
                                break
                if chgurl:
                    if self.targpass == defpass:
                        raise Exception("Must specify a non-default password to onboard this BMC")
                    wc.set_header('If-Match', '*')
                    cpr = await wc.grab_json_response_with_status(chgurl, {'Password': self.targpass}, method='PATCH')
                    if cpr[1] >= 200 and cpr[1] < 300:
                        self.curruser = defuser
                        self.currpass = self.targpass
                        wc.set_basic_credentials(self.curruser, self.currpass)
                        _, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
                        tries = 10
                        while status >= 300 and tries:
                            tries -= 1
                            await asyncio.sleep(1)
                            _, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
                        if status >= 300:
                            raise Exception("BMC does not accept the new password")
                    return wc

            if status > 400:
                self.trieddefault = True
                if status == 401:
                    wc.set_basic_credentials(defuser, self.targpass)
                    rsp, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
                    if status == 200:  # Default user still, but targpass
                        self.currpass = self.targpass
                        self.curruser = defuser
                        return wc
                    elif self.targuser != defuser:
                        wc.set_basic_credentials(self.targuser, self.targpass)
                        rsp, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
                    if status != 200:
                        raise Exception("Target BMC does not recognize firmware default credentials nor the confluent stored credential")
            else:
                self.curruser = defuser
                self.currpass = defpass
                return wc
        if self.curruser:
            wc.set_basic_credentials(self.curruser, self.currpass)
            rsp, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
            if status != 200:
                return None
            return wc
        wc.set_basic_credentials(self.targuser, self.targpass)
        rsp, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
        if status != 200:
            return None
        self.curruser = self.targuser
        self.currpass = self.targpass
        return wc

    async def target_account_url(self, wc):
        srvroot = await self.srvroot(wc)
        asrv = srvroot.get('AccountService', {}).get('@odata.id')
        rsp, status = await wc.grab_json_response_with_status(asrv)
        if status == 403:
            try:
                rsp = json.loads(rsp)
                extinfo = rsp.get('@Message.ExtendedInfo', [])
                for info in extinfo:
                    if info.get('MessageId') == 'Base.1.18.1.PasswordChangeRequired':
                        url = info.get('MessageArgs', [None])[0]
                        if url:
                            return url
                raise Exception("Access forbidden: Password change required but no URL provided")
            except Exception:
                raise Exception("Failed to parse JSON response from BMC")
        accts = rsp.get('Accounts', {}).get('@odata.id')
        rsp, status = await wc.grab_json_response_with_status(accts)
        accts = rsp.get('Members', [])
        for accturl in accts:
            accturl = accturl.get('@odata.id', '')
            if accturl:
                rsp, status = await wc.grab_json_response_with_status(accturl)
                if rsp.get('UserName', None) == self.curruser:
                    targaccturl = accturl
                    break
        else:
            raise Exception("Unable to identify Account URL to modify on this BMC")
        return targaccturl

    async def config(self, nodename):
        self.nodename = nodename
        creds = self.configmanager.get_node_attributes(
            nodename, ['secret.hardwaremanagementuser',
                       'secret.hardwaremanagementpassword',
                       'secret.initialhardwaremanagementuser',
                       'secret.initialhardwaremanagementpassword',
                       'hardwaremanagement.manager',
                       'hardwaremanagement.method',
                       'console.method'],
            True)
        cd = creds.get(nodename, {})
        defuser = cd.get('secret.initialhardwaremanagementuser', {}).get('value', None)
        defpass = cd.get('secret.initialhardwaremanagementpassword', {}).get('value', None)
        if defuser is None or defpass is None:
            ndefuser, ndefpass = self.get_firmware_default_account_info()
            if not defuser:
                defuser = ndefuser
            if not defpass:
                defpass = ndefpass
        if not isinstance(defuser, str) and isinstance(defuser, bytes):
            defuser = defuser.decode('utf-8')
        if not isinstance(defpass, str) and isinstance(defpass, bytes):
            defpass = defpass.decode('utf-8')
        self.defuser = defuser
        self.defpass = defpass
        user, passwd, _ = self.get_node_credentials(
                nodename, creds, defuser, defpass)
        user = util.stringify(user)
        passwd = util.stringify(passwd)
        self.targuser = user
        self.targpass = passwd
        wc = await self._get_wc()
        authupdate = {}
        wc.set_header('Content-Type', 'application/json')
        if user != self.curruser:
            authupdate['UserName'] = user
        if passwd != self.currpass:
            authupdate['Password'] = passwd
        if authupdate:
            targaccturl = await self.target_account_url(wc)
            rsp, status = await wc.grab_json_response_with_status(targaccturl, authupdate, method='PATCH')
            if status >= 300:
                raise Exception("Failed attempting to update credentials on BMC")
            self.curruser = user
            self.currpass = passwd
            wc.set_basic_credentials(user, passwd)
            _, status = await wc.grab_json_response_with_status('/redfish/v1/Managers')
            tries = 10
            while tries and status >= 300:
                tries -= 1
                await asyncio.sleep(1.0)
                _, status = await wc.grab_json_response_with_status(
                    '/redfish/v1/Managers')
        if (cd.get('hardwaremanagement.method', {}).get('value', 'ipmi') != 'redfish'
                or cd.get('console.method', {}).get('value', None) == 'ipmi'):
            await self.enable_ipmi(wc)
        if ('hardwaremanagement.manager' in cd and
                cd['hardwaremanagement.manager']['value'] and
                not cd['hardwaremanagement.manager']['value'].startswith(
                    'fe80::')):
            newip = cd['hardwaremanagement.manager']['value']
            newip = newip.split('/', 1)[0]
            newipinfo = (await asyncio.get_running_loop().getaddrinfo(newip, 0))[0]
            newip = newipinfo[-1][0]
            if ':' in newip:
                raise exc.NotImplementedException('IPv6 remote config TODO')
            mgrinfo = await self.mgrinfo(wc)
            hifurls = await get_host_interface_urls(wc, mgrinfo)
            mgtnicinfo = mgrinfo['EthernetInterfaces']['@odata.id']
            mgtnicinfo = await wc.grab_json_response(mgtnicinfo)
            mgtnics = [x['@odata.id'] for x in mgtnicinfo.get('Members', [])]
            actualnics = []
            for candnic in mgtnics:
                if candnic in hifurls:
                    continue
                actualnics.append(candnic)
            if len(actualnics) != 1:
                compip = self.ipaddr
                if ':' in compip:
                    compip = compip.split('%')[0]
                    ipkey = 'IPv6Addresses'
                else:
                    ipkey = 'IPv4Addresses'
                actualnic = None
                for curractnic in actualnics:
                    currnicinfo = await wc.grab_json_response(curractnic)
                    for targipaddr in currnicinfo.get(ipkey, []):
                        targipaddr = targipaddr.get('Address', 'Z')
                        if compip == targipaddr:
                            actualnic = curractnic
                            break
                    if actualnic:
                        break
                else:
                    raise Exception("Unable to detect active NIC of multi-nic bmc")
                actualnics = [actualnic]
            currnet = await wc.grab_json_response(actualnics[0])
            netconfig = await netutil.get_nic_config(self.configmanager, nodename, ip=newip)
            newconfig = {
                "Address": newip,
                "SubnetMask": netutil.cidr_to_mask(netconfig['prefix']),
                }
            newgw = netconfig['ipv4_gateway']
            if newgw:
                newconfig['Gateway'] = newgw
            else:
                newconfig['Gateway'] = newip  # required property, set to self just to have a value
            for net in currnet.get("IPv4Addresses", []):
                if net["Address"] == newip and net["SubnetMask"] == newconfig['SubnetMask'] and (not newgw or newconfig['Gateway'] == newgw):
                    break
            else:
                wc.set_header('If-Match', '*')
                rsp, status = await wc.grab_json_response_with_status(actualnics[0], {
                    'DHCPv4': {'DHCPEnabled': False},
                    'IPv4StaticAddresses': [newconfig]}, method='PATCH')
        elif self.ipaddr.startswith('fe80::'):
            await self.configmanager.set_node_attributes(
                {nodename: {'hardwaremanagement.manager': self.ipaddr}})
        else:
            raise exc.TargetEndpointUnreachable(
                'hardwaremanagement.manager must be set to desired address (No IPv6 Link Local detected)')

    async def autosign_certificate(self):
        nodename = self.nodename
        hwmgt_method = self.configmanager.get_node_attributes(
            nodename, 'hardwaremanagement.method').get(
                nodename, {}).get('hardwaremanagement.method', {}).get('value', 'ipmi')
        if hwmgt_method != 'redfish':
            return
        tls_lifetime = self.configmanager.get_node_attributes(nodename, 'pubkeys.tls_lifetime')
        tls_lifetime = tls_lifetime.get(nodename, {}).get('pubkeys.tls_lifetime', {}).get('value', 47)
        if not tls_lifetime:
            tls_lifetime = 47
        tls_lifetime = int(tls_lifetime)
        proc = await asyncio.create_subprocess_exec(
            '/opt/confluent/bin/nodecertutil', nodename, 'signbmccert', '--days', str(tls_lifetime)
        )
        await proc.wait()

async def remote_nodecfg(nodename, cfm):
    cfg = cfm.get_node_attributes(
            nodename, 'hardwaremanagement.manager')
    ipaddr = cfg.get(nodename, {}).get('hardwaremanagement.manager', {}).get(
        'value', None)
    ipaddr = ipaddr.split('/', 1)[0]
    ipaddr = (await asyncio.get_running_loop().getaddrinfo(ipaddr, 0))[0][-1]
    if not ipaddr:
        raise Exception('Cannot remote configure a system without known '
                         'address')
    info = {'addresses': [ipaddr]}
    nh = NodeHandler(info, cfm)
    await nh.config(nodename)

if __name__ == '__main__':
    import confluent.config.configmanager as cfm
    c = cfm.ConfigManager(None)
    import sys
    info = {'addresses': [[sys.argv[1]]] }
    print(repr(info))
    testr = NodeHandler(info, c)
    asyncio.run(testr.config(sys.argv[2]))
