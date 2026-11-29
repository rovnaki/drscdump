"""SMB-free DRSUAPI/SAMR RPC layer.

The only piece of ``impacket``'s ``RemoteOperations`` that actually needs SMB is
the *bootstrap*: it uses the SMB session as a carrier for the target host, the
remote name (Kerberos SPN!) and the credentials.  Everything else - DRSBind,
DRSCrackNames, DRSGetNCChanges, SAMR enumeration - is plain MS-RPC and works
over ``ncacn_ip_tcp``.

This module supplies a socket-free SMB shim plus a subclass that re-implements
the two bootstrap paths over the endpoint mapper (TCP/135) and Kerberos, while
inheriting every parsing/replication method from :class:`RemoteOperations`
unchanged.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Optional

from impacket.dcerpc.v5 import drsuapi, epm, samr, transport
from impacket.dcerpc.v5.rpcrt import (
    RPC_C_AUTHN_GSS_NEGOTIATE,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
)
from impacket.examples.secretsdump import NTDSHashes, RemoteOperations
from impacket.krb5 import constants
from impacket.krb5.kerberosv5 import KerberosError
from impacket.ldap.ldaptypes import LDAP_SID

from .errors import DrscdumpError

LOG = logging.getLogger('drscdump')

# Matches the endpoint mapper answer we insist on: ncacn_ip_tcp:<ip-or-host>[<port>]
_TCP_BINDING = re.compile(r'^ncacn_ip_tcp:(?P<host>[^\[\]]+)\[(?P<port>\d+)\]$', re.IGNORECASE)


def _decode_lpwstr(value) -> str:
    """NDR LPWSTR values arrive as str/bytes, usually with a trailing NUL."""

    if value is None:
        return ''
    if isinstance(value, bytes):
        text = value.decode('utf-16le', 'replace') if b'\x00' in value[:2] else value.decode('utf-8', 'replace')
    else:
        text = str(value)
    return text.rstrip('\x00')


def binding_port(binding: str) -> Optional[int]:
    """Extract the dynamic port from an ``ncacn_ip_tcp:host[port]`` binding."""

    match = _TCP_BINDING.match(binding or '')
    if match is None:
        return None
    return int(match.group('port'))


class SMBSessionShim:
    """Stand-in for impacket's SMB connection; carries data only, never sockets.

    ``RemoteOperations.__init__`` calls ``setTimeout()`` and a handful of
    getters.  ``NTDSHashes`` additionally uses the machine name / DNS domain for
    the machine-account Kerberos salt.  All of that is data we already know, so
    no network object is required.
    """

    def __init__(self, dc_ip: str, dc_fqdn: str, username: str, domain: str):
        self._dc_ip = dc_ip
        self._dc_fqdn = dc_fqdn
        self._username = username
        self._domain = domain
        first_label = dc_fqdn.split('.')[0] if dc_fqdn else ''
        self._server_name = first_label.upper().rstrip('$') + '$' if first_label else ''
        # NetBIOS domain is the first label of the DNS domain, upper-cased.
        domain_first = domain.split('.')[0] if domain else ''
        self._server_domain = domain_first.upper()

    # -- RemoteOperations / SMB-session surface -------------------------------
    def setTimeout(self, value):  # noqa: N802 - impacket naming
        return None

    def getRemoteHost(self):  # noqa: N802
        return self._dc_ip

    def getRemoteName(self):  # noqa: N802
        return self._dc_fqdn

    def getCredentials(self):  # noqa: N802
        # (username, password, domain, lmhash, nthash, aesKey, TGT, TGS)
        return (self._username, '', self._domain, '', '', '', None, None)

    def getServerName(self):  # noqa: N802
        return self._server_name

    def getServerDomain(self):  # noqa: N802
        return self._server_domain

    def getServerDNSDomainName(self):  # noqa: N802
        return self._domain

    # -- helpers used by the DRS bootstrap ------------------------------------
    def setServerName(self, value):  # noqa: N802
        """Replace the NetBIOS host name with the authoritative DRS value."""

        text = _decode_lpwstr(value).strip().rstrip('$')
        if text:
            self._server_name = text.upper()

    def setServerDomain(self, value):  # noqa: N802
        text = _decode_lpwstr(value).strip()
        if text:
            self._server_domain = text.upper()


class SMBFreeRemoteOperations(RemoteOperations):
    """``RemoteOperations`` whose DRS and SAMR transports are TCP/Kerberos only."""

    def __init__(self, smbConnection, doKerberos=True, kdcHost=None,
                 username='', domain='', tgt=None, tgs=None,
                 timeout=8.0, retries=3, noSamr=False):
        super().__init__(smbConnection, doKerberos, kdcHost, None)
        self._shim = smbConnection
        self._auth_username = username
        self._auth_domain = domain
        self._tgt = tgt
        self._tgs = tgs
        self._timeout = float(timeout)
        self._retries = max(1, int(retries))
        self._no_samr = bool(noSamr)
        self._binding_drs = None
        self._binding_samr = None

    # ------------------------------------------------------------------ utils
    @property
    def dc_ip(self) -> str:
        return self._shim.getRemoteHost()

    @property
    def dc_fqdn(self) -> str:
        return self._shim.getRemoteName()

    def _new_transport(self, binding: str):
        rpc = transport.DCERPCTransportFactory(binding)
        rpc.setRemoteHost(self.dc_ip)
        # This is what makes the Kerberos SPN host/<dc-fqdn> and avoids SMB.
        rpc.setRemoteName(self.dc_fqdn)
        if hasattr(rpc, 'set_credentials'):
            rpc.set_credentials(self._auth_username, '', self._auth_domain,
                                TGT=self._tgt, TGS=self._tgs)
            rpc.set_kerberos(True, self._kdc_host)
        if hasattr(rpc, 'set_connect_timeout'):
            rpc.set_connect_timeout(self._timeout)
        return rpc

    @property
    def _kdc_host(self) -> Optional[str]:
        return getattr(self, '_RemoteOperations__kdcHost', None)

    def _epm_hept_map(self, interface_uuid, label: str) -> str:
        """Ask the endpoint mapper (TCP/135) for a dynamic TCP port, with retries."""

        last_error = None
        for attempt in range(1, self._retries + 1):
            dce135 = None
            try:
                transport135 = transport.DCERPCTransportFactory(
                    r'ncacn_ip_tcp:%s[135]' % self.dc_ip)
                if hasattr(transport135, 'set_connect_timeout'):
                    transport135.set_connect_timeout(self._timeout)
                dce135 = transport135.get_dce_rpc()
                dce135.connect()
                binding = epm.hept_map(self.dc_ip, interface_uuid,
                                       protocol='ncacn_ip_tcp', dce=dce135)
                if dce135 is not None:
                    try:
                        dce135.disconnect()
                    except Exception:  # pragma: no cover - best effort
                        pass
                LOG.debug('epm.hept_map(%s -> %s) = %r (attempt %d/%d)',
                          self.dc_ip, label, binding, attempt, self._retries)
                if not isinstance(binding, str) or not _TCP_BINDING.match(binding):
                    raise DrscdumpError(
                        'The endpoint mapper returned a non-TCP binding for %s: %r. '
                        'drscdump only speaks ncacn_ip_tcp (no ncacn_np/SMB '
                        'fallback); check that the DC actually exposes %s over '
                        'TCP.' % (label, binding, label))
                port = binding_port(binding)
                LOG.debug('%s dynamic port: %s', label, port)
                return binding
            except DrscdumpError:
                raise
            except Exception as error:  # timeouts, filtered 135, RPC faults
                last_error = error
                LOG.debug('epm.hept_map(%s) attempt %d/%d failed: %s',
                          label, attempt, self._retries, error)
                if dce135 is not None:
                    try:
                        dce135.disconnect()
                    except Exception:  # pragma: no cover
                        pass
                if attempt < self._retries:
                    time.sleep(min(2.0, 0.5 * (2 ** (attempt - 1))))
        raise DrscdumpError(
            'Could not reach the endpoint mapper (TCP/135) on %s while looking up '
            '%s after %d attempt(s): %s. TCP/135 must be reachable directly; this '
            'tool never falls back to SMB/LDAP.' % (
                self.dc_ip, label, self._retries, last_error)) from last_error

    def _connect_bound(self, binding: str, interface_uuid, label: str):
        """connect()+bind() a fresh authenticated DCE/RPC transport, with retries."""

        last_error = None
        for attempt in range(1, self._retries + 1):
            dce = None
            try:
                rpc = self._new_transport(binding)
                dce = rpc.get_dce_rpc()
                dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
                dce.set_auth_type(RPC_C_AUTHN_GSS_NEGOTIATE)
                dce.connect()
                dce.bind(interface_uuid)
                return dce
            except KerberosError as error:
                code = error.getErrorCode()
                name = ''
                try:
                    name = constants.ErrorCodes(code).name
                except Exception:
                    pass
                raise DrscdumpError(
                    'Kerberos authentication for %s at %s failed: could not obtain '
                    'or use a service ticket for SPN host/%s from KDC %s (KDC/AP '
                    'error %s %s). Make sure the ccache holds a valid krbtgt/<REALM> '
                    'TGT, that TCP/88 is reachable, and run with --debug for the '
                    'full exchange.' % (
                        label, binding, self.dc_fqdn, self._kdc_host, code, name)) from error
            except Exception as error:
                last_error = error
                LOG.debug('%s connect/bind attempt %d/%d to %s failed: %s',
                          label, attempt, self._retries, binding, error)
                if dce is not None:
                    try:
                        dce.disconnect()
                    except Exception:  # pragma: no cover
                        pass
                if attempt < self._retries:
                    time.sleep(min(2.0, 0.5 * (2 ** (attempt - 1))))
        raise DrscdumpError(
            'Could not bind %s at %s after %d attempt(s): %s. The dynamic RPC port '
            'returned by the endpoint mapper must be reachable from this host.' % (
                label, binding, self._retries, last_error)) from last_error

    # -------------------------------------------------------------- DRS bind
    def _RemoteOperations__connectDrds(self):  # noqa: N802 - deliberately mangled
        binding = self._epm_hept_map(drsuapi.MSRPC_UUID_DRSUAPI, 'DRSUAPI')
        self._binding_drs = binding
        LOG.debug('Kerberos SPN in use: host/%s (KDC %s)', self.dc_fqdn, self._kdc_host)
        dce = self._connect_bound(binding, drsuapi.MSRPC_UUID_DRSUAPI, 'DRSUAPI')

        # Everything below is stock impacket, kept byte-for-byte apart from the
        # transport bootstrap above.
        self._RemoteOperations__drsr = dce
        self._RemoteOperations__domainName = self._auth_domain

        request = drsuapi.DRSBind()
        request['puuidClientDsa'] = drsuapi.NTDSAPI_CLIENT_GUID
        drs = drsuapi.DRS_EXTENSIONS_INT()
        drs['cb'] = len(drs)
        drs['dwFlags'] = (drsuapi.DRS_EXT_GETCHGREQ_V6 | drsuapi.DRS_EXT_GETCHGREPLY_V6 |
                          drsuapi.DRS_EXT_GETCHGREQ_V8 | drsuapi.DRS_EXT_STRONG_ENCRYPTION |
                          drsuapi.DRS_EXT_NONDOMAIN_NCS)
        drs['SiteObjGuid'] = drsuapi.NULLGUID
        drs['Pid'] = 0
        drs['dwReplEpoch'] = 0
        drs['dwFlagsExt'] = 0
        drs['ConfigObjGUID'] = drsuapi.NULLGUID
        drs['dwExtCaps'] = 0xffffffff
        request['pextClient']['cb'] = len(drs)
        request['pextClient']['rgb'] = list(drs.getData())

        try:
            resp = dce.request(request)
        except Exception as error:
            raise DrscdumpError(
                'The DC rejected DRSBind at %s (%s): %s. The Kerberos TGT must be '
                'issued to an account that holds "Replicating Directory Changes" / '
                '"Replicating Directory Changes (All)" (e.g. a Domain Controller '
                'machine account or a Domain Admin).' % (
                    self.dc_fqdn, binding, error)) from error
        if LOG.isEnabledFor(logging.DEBUG):
            try:
                LOG.debug('DRSBind() answer')
                resp.dump()
            except Exception:  # pragma: no cover - decoding is best effort
                LOG.debug('DRSBind() answer could not be dumped as text')

        drs_extensions = drsuapi.DRS_EXTENSIONS_INT()
        ppext_server = b''.join(resp['ppextServer']['rgb']) + b'\x00' * (
            len(drsuapi.DRS_EXTENSIONS_INT()) - resp['ppextServer']['cb'])
        drs_extensions.fromString(ppext_server)

        if drs_extensions['dwReplEpoch'] != 0:
            LOG.debug("DC's dwReplEpoch != 0, setting it to %d and calling DRSBind again",
                      drs_extensions['dwReplEpoch'])
            drs['dwReplEpoch'] = drs_extensions['dwReplEpoch']
            request['pextClient']['cb'] = len(drs)
            request['pextClient']['rgb'] = list(drs.getData())
            resp = dce.request(request)

        self._RemoteOperations__hDrs = resp['phDrs']

        try:
            resp = drsuapi.hDRSDomainControllerInfo(
                self._RemoteOperations__drsr, self._RemoteOperations__hDrs,
                self._RemoteOperations__domainName, 2)
        except Exception as error:
            raise DrscdumpError(
                'DRSDomainControllerInfo failed on %s (%s): %s' % (
                    self.dc_fqdn, binding, error)) from error
        if LOG.isEnabledFor(logging.DEBUG):
            try:
                LOG.debug('DRSDomainControllerInfo() answer')
                resp.dump()
            except Exception:  # pragma: no cover
                LOG.debug('DRSDomainControllerInfo() answer could not be dumped')

        if resp['pmsgOut']['V2']['cItems'] > 0:
            item = resp['pmsgOut']['V2']['rItems'][0]
            self._RemoteOperations__NtdsDsaObjectGuid = item['NtdsDsaObjectGuid']
            netbios = _decode_lpwstr(item['NetbiosName']).strip()
            if netbios:
                self._shim.setServerName(netbios)
                LOG.debug('DC NetBIOS name: %s', self._shim.getServerName())
            self._shim.setServerDomain(self._auth_domain.split('.')[0])
        else:
            raise DrscdumpError(
                "The DC did not return DRS domain-controller info for domain %s; "
                'cannot continue.' % self._RemoteOperations__domainName)

    # ------------------------------------------------------------- SAMR bind
    def connectSamr(self, domain):  # noqa: N802 - impacket naming
        if self._no_samr:
            raise DrscdumpError(
                'SAMR was disabled with --no-samr but this operation requires it.')
        binding = self._epm_hept_map(samr.MSRPC_UUID_SAMR, 'SAMR')
        self._binding_samr = binding
        dce = self._connect_bound(binding, samr.MSRPC_UUID_SAMR, 'SAMR')
        try:
            resp = samr.hSamrConnect(dce)
        except Exception as error:
            raise DrscdumpError('hSamrConnect failed on %s (%s): %s' % (
                self.dc_fqdn, binding, error)) from error
        server_handle = resp['ServerHandle']

        candidates = []
        for candidate in (domain, self._shim.getServerDomain(),
                          self._auth_domain.split('.')[0],
                          self._auth_domain.split('.')[0].upper()):
            candidate = _decode_lpwstr(candidate).strip()
            if candidate and candidate not in candidates:
                candidates.append(candidate)

        last_error = None
        for candidate in candidates:
            try:
                lookup = samr.hSamrLookupDomainInSamServer(dce, server_handle, candidate)
                domain_sid = lookup['DomainId'].formatCanonical()
                opened = samr.hSamrOpenDomain(dce, serverHandle=server_handle,
                                              domainId=lookup['DomainId'])
            except Exception as error:
                last_error = error
                LOG.debug('SAMR domain lookup %r failed: %s', candidate, error)
                continue
            self._RemoteOperations__domainSid = domain_sid
            self._RemoteOperations__domainHandle = opened['DomainHandle']
            self._RemoteOperations__domainName = candidate
            self._RemoteOperations__samr = dce
            LOG.debug('SAMR over %s: domain %s SID %s', binding, candidate, domain_sid)
            return
        raise DrscdumpError(
            'SAMR hSamrLookupDomainInSamServer failed on %s (%s) for all candidate '
            'names %r: %s. Use --no-samr together with -just-dc-user to skip SAMR '
            '(full -just-dc dumps need SAMR).' % (
                self.dc_fqdn, binding, candidates, last_error)) from last_error

    # ------------------------------------------------------------ machine info
    def getMachineNameAndDomain(self):  # noqa: N802
        return self._shim.getServerName(), self._shim.getServerDomain()

    # --------------------------------------------------------------- domain SID
    def getDomainSid(self):
        sid = getattr(self, '_RemoteOperations__domainSid', None)
        if sid is not None:
            return sid
        if self._no_samr:
            self._RemoteOperations__domainSid = self._derive_domain_sid_via_cracknames()
            return self._RemoteOperations__domainSid
        if getattr(self, '_RemoteOperations__samr', None) is None:
            self.connectSamr(self.getMachineNameAndDomain()[1])
        return self._RemoteOperations__domainSid

    def _derive_domain_sid_via_cracknames(self) -> str:
        """Derive the domain SID without SAMR.

        DRSCrackNames on this DC does not support formatDesired =
        DS_SID_OR_SID_HISTORY_NAME (it answers ERROR_DS_NAME_ERROR_NOT_FOUND),
        so we crack the DC machine account to its objectGUID, replicate that one
        object and strip the RID from its objectSid attribute.
        """

        netbios = (self._shim.getServerDomain() or self._auth_domain.split('.')[0]).upper()
        host = (self._shim.getServerName() or self.dc_fqdn.split('.')[0]).upper().rstrip('$')
        guid = None
        for candidate in ('%s\\%s$' % (netbios, host), '%s$' % host):
            try:
                cracked = self.DRSCrackNames(
                    drsuapi.DS_NAME_FORMAT.DS_NT4_ACCOUNT_NAME,
                    drsuapi.DS_NAME_FORMAT.DS_UNIQUE_ID_NAME, name=candidate)
            except Exception as error:
                LOG.debug('DRSCrackNames(%r) failed: %s', candidate, error)
                continue
            result = cracked['pmsgOut']['V1']['pResult']
            if result['cItems'] == 1 and result['rItems'][0]['status'] == 0:
                guid = _decode_lpwstr(result['rItems'][0]['pName'])
                LOG.debug('Cracked %r to GUID %s', candidate, guid)
                break
        if not guid:
            raise DrscdumpError(
                'Could not crack the DC machine account %s\\%s$ or %s$ to a GUID '
                'without SAMR; cannot derive the domain SID.' % (netbios, host, host))

        record = self.DRSGetNCChangesGuid(guid)
        reply_version = 'V%d' % record['pdwOutVersion']
        v8 = record['pmsgOut'][reply_version]
        prefix_table = v8['PrefixTableSrc']['pPrefixEntry']
        obj_sid = None
        for attr in v8['pObjects']['Entinf']['AttrBlock']['pAttr']:
            try:
                att_id = drsuapi.OidFromAttid(prefix_table, attr['attrTyp'])
            except Exception:
                att_id = attr['attrTyp']
            if att_id == NTDSHashes.ATTRTYP_TO_ATTID['objectSid']:
                if attr['AttrVal']['valCount'] > 0:
                    obj_sid = b''.join(attr['AttrVal']['pAVal'][0]['pVal'])
                break
        if not obj_sid:
            raise DrscdumpError(
                'DRSGetNCChanges returned no objectSid for the DC account; cannot '
                'derive the domain SID without SAMR.')
        account_sid = LDAP_SID(data=obj_sid).formatCanonical()
        domain_sid = '-'.join(account_sid.split('-')[:-1])
        LOG.debug('DC account SID %s -> domain SID %s (RID stripped)', account_sid, domain_sid)
        return domain_sid

    # ------------------------------------------------------------------ housekeeping
    def finish(self):  # noqa: D401 - impacket naming
        for attribute in ('_RemoteOperations__drsr', '_RemoteOperations__samr'):
            connection = getattr(self, attribute, None)
            if connection is None:
                continue
            try:
                connection.disconnect()
            except Exception:  # pragma: no cover - best effort
                pass
        try:
            super().finish()
        except Exception:  # pragma: no cover - the service-control part is unused
            LOG.debug('RemoteOperations.finish() raised; ignored', exc_info=True)
