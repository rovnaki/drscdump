"""Target description and Kerberos credential acquisition.

This module knows how to turn a ``[domain/]username[@dc-fqdn]`` string plus the
usual impacket-style switches into a :class:`Target`, and how to load the
Kerberos material the RPC layer needs:

* ``-k``/``--ccache`` (or ``$KRB5CCNAME``): load the ccache, pick the
  ``krbtgt/<REALM>`` TGT, refuse it when expired, and pass a TGS for
  ``host/<dc-fqdn>`` when the cache happens to hold one;
* ``-hashes`` / ``-aesKey`` / password: do a normal Kerberos AS-REQ against the
  DC (TCP/88) and keep the TGT.

Nothing here talks SMB or LDAP.  Time maths is done on the raw ccache epochs
(``cred['time']['endtime']`` et al.) because the ``open``/``klist`` style
pretty-printers render local time and would be misleading.
"""

from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Optional

from impacket.krb5 import constants
from impacket.krb5.asn1 import AS_REP
from impacket.krb5.ccache import CCache
from impacket.krb5.kerberosv5 import KerberosError, getKerberosTGT
from impacket.krb5.types import Principal
from pyasn1.codec.der import decoder

from .errors import DrscdumpError

DEFAULT_TIMEOUT = 8.0
DEFAULT_RETRIES = 3


@dataclass
class Target:
    """Everything the RPC layer needs to know about the DC and the operator."""

    dc_fqdn: str
    dc_ip: str
    domain: str
    username: str
    kerberos: bool = True
    ccache: Optional[str] = None
    kdc_host: Optional[str] = None
    timeout: float = DEFAULT_TIMEOUT
    retries: int = DEFAULT_RETRIES
    no_samr: bool = False


@dataclass
class KerberosMaterial:
    """The TGT/TGS dictionaries expected by ``set_credentials()``."""

    realm: str
    username: str
    tgt: dict
    tgs: Optional[dict] = None
    source: str = ''
    tgt_endtime: Optional[int] = None


def format_epoch(epoch: Optional[int]) -> str:
    """Render a ccache epoch as a stable UTC string (local time is a trap)."""

    if epoch is None:
        return 'n/a'
    try:
        return datetime.fromtimestamp(int(epoch), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (OverflowError, OSError, ValueError):
        return str(epoch)


def _as_text(value) -> str:
    """ccache principals pretty-print as ``bytes``; normalise to ``str``."""

    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return str(value)


def credential_server(cred) -> str:
    """Return ``krbtgt/REALM@REALM`` style server string for a ccache entry."""

    try:
        return _as_text(cred['server'].prettyPrint())
    except Exception:  # pragma: no cover - defensive for exotic ccache layouts
        return ''


def credential_client(cred) -> str:
    try:
        return _as_text(cred['client'].prettyPrint())
    except Exception:  # pragma: no cover - defensive
        return ''


def check_tgt_expiry(endtime: Optional[int], now: Optional[float] = None,
                     label: str = 'Kerberos TGT') -> None:
    """Raise :class:`DrscdumpError` when ``endtime`` is in the past."""

    if endtime is None:
        return
    current = time.time() if now is None else now
    if int(endtime) <= int(current):
        raise DrscdumpError(
            '%s expired at %s (now %s). Obtain a fresh ticket, e.g. run kinit '
            'again or point --ccache at a valid cache.' % (
                label, format_epoch(endtime), format_epoch(int(current))))


def find_tgt_credential(credentials: Iterable, realm: str):
    """Pick the ``krbtgt/<realm>@<realm>`` credential out of a ccache.

    Exact ``krbtgt/<REALM>@<REALM>`` always wins; if that is missing we accept
    any ``krbtgt/*@<REALM>`` TGT living in the same realm (cross-realm TGTs are
    useless to us but at least the error message then names something real).
    """

    exact = 'KRBTGT/%s@%s' % (realm.upper(), realm.upper())
    wanted_prefix = 'KRBTGT/'
    wanted_suffix = '@' + realm.upper()
    fallback = None
    for cred in credentials:
        server = credential_server(cred).upper()
        if server == exact:
            return cred
        if server.startswith(wanted_prefix) and server.endswith(wanted_suffix) and fallback is None:
            fallback = cred
    return fallback


def find_host_tgs_credential(credentials: Iterable, dc_fqdn: str, realm: str):
    """Return a cached ``host/<dc-fqdn>`` service ticket, when present."""

    wanted = 'HOST/%s' % dc_fqdn.upper()
    realm = realm.upper()
    for cred in credentials:
        server = credential_server(cred).upper()
        service, _, cred_realm = server.partition('@')
        if service == wanted and cred_realm == realm:
            return cred
    return None


def load_ccache_tickets(path: Optional[str] = None, domain: str = '',
                        dc_fqdn: str = '', username: str = '') -> KerberosMaterial:
    """Load a TGT (and optionally a host TGS) from a Kerberos ccache file."""

    ccache_path = path or os.environ.get('KRB5CCNAME', '')
    if not ccache_path:
        raise DrscdumpError(
            'No Kerberos ccache given: pass --ccache PATH or set $KRB5CCNAME '
            '(and use -k).')
    if ccache_path.lower().startswith('file:'):
        ccache_path = ccache_path[5:]
    if not os.path.isfile(ccache_path):
        raise DrscdumpError('Kerberos ccache %r does not exist. Point --ccache '
                            'at a valid ccache or set $KRB5CCNAME.' % ccache_path)
    try:
        cache = CCache.loadFile(ccache_path)
    except Exception as error:
        raise DrscdumpError('Cannot parse Kerberos ccache %r: %s' % (ccache_path, error)) from error
    credentials = list(getattr(cache, 'credentials', []) or [])
    if not credentials:
        raise DrscdumpError('Kerberos ccache %r contains no credentials.' % ccache_path)

    try:
        realm = _as_text(cache.principal.realm['data'])
    except Exception:  # pragma: no cover - malformed cache
        realm = ''
    realm = (domain or realm or '').upper()

    tgt_credential = find_tgt_credential(credentials, realm)
    if tgt_credential is None:
        available = ', '.join(credential_server(cred) or '<unknown>' for cred in credentials)
        raise DrscdumpError(
            'Kerberos ccache %r has no TGT for realm %s (looked for '
            'krbtgt/%s@%s). Credentials present: %s' % (
                ccache_path, realm or '<unknown>', realm or 'REALM', realm or 'REALM',
                available))

    endtime = tgt_credential['time']['endtime']
    client = credential_client(tgt_credential)
    check_tgt_expiry(endtime, label='TGT for %s in %s' % (client or 'ccache', ccache_path))

    try:
        tgt_dictionary = tgt_credential.toTGT()
    except Exception as error:
        raise DrscdumpError('Could not extract the TGT from %r: %s' % (ccache_path, error)) from error

    tgs_dictionary = None
    tgs_credential = find_host_tgs_credential(credentials, dc_fqdn, realm) if dc_fqdn else None
    if tgs_credential is not None:
        try:
            tgs_dictionary = tgs_credential.toTGS()
        except Exception:  # pragma: no cover - non-fatal, we can ask the KDC
            tgs_dictionary = None

    ticket_username = (client.split('@')[0] if client else '') or username
    if not ticket_username:
        raise DrscdumpError('Could not determine the principal name from ccache %r.' % ccache_path)

    return KerberosMaterial(
        realm=realm,
        username=ticket_username,
        tgt=tgt_dictionary,
        tgs=tgs_dictionary,
        source='ccache:%s' % ccache_path,
        tgt_endtime=endtime,
    )


def _parse_hashes(value: str):
    if not value:
        return b'', b''
    parts = value.split(':')
    if len(parts) == 1:
        return b'', parts[0]
    lmhash, nthash = parts[0], parts[1]
    return lmhash, nthash


def load_password_tickets(username: str, password: str, domain: str,
                          hashes: str = '', aes_key: str = '',
                          kdc_host: Optional[str] = None) -> KerberosMaterial:
    """Obtain a TGT with an AS-REQ (password, NT hash or AES key)."""

    if not username:
        raise DrscdumpError('A username is required for password/hash/AES-key '
                            'Kerberos authentication.')
    if not domain:
        raise DrscdumpError('A domain is required for password/hash/AES-key '
                            'Kerberos authentication (use -domain or target syntax).')
    lmhash, nthash = _parse_hashes(hashes)

    principal = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    try:
        tgt, cipher, _old_session_key, session_key = getKerberosTGT(
            principal, password or '', domain, lmhash, nthash, aes_key or '', kdc_host)
    except KerberosError as error:
        raise DrscdumpError(
            'AS-REQ for %s@%s failed: %s. Check the credential and that the KDC '
            '(TCP/88) is reachable at %s.' % (
                username, domain, _kerberos_error_text(error), kdc_host or domain)) from error
    except Exception as error:
        raise DrscdumpError('AS-REQ for %s@%s failed: %s' % (username, domain, error)) from error

    try:
        as_rep = decoder.decode(tgt, asn1Spec=AS_REP())[0]
        realm = str(as_rep['crealm']).upper()
    except Exception:
        realm = domain.upper()

    return KerberosMaterial(
        realm=realm,
        username=username,
        tgt={'KDC_REP': tgt, 'cipher': cipher, 'sessionKey': session_key},
        tgs=None,
        source='as-req:%s@%s' % (username, realm),
        tgt_endtime=None,
    )


def _kerberos_error_text(error: KerberosError) -> str:
    code = error.getErrorCode()
    name = ''
    try:
        name = constants.ErrorCodes(code).name
    except Exception:
        pass
    try:
        description = error.getErrorString()
    except Exception:
        description = ''
    return ('KDC error %s%s%s' % (
        code, ' (%s)' % name if name else '',
        ': %s' % description if description else ''))


def resolve_dc_ip(dc_fqdn: str) -> str:
    """Resolve the DC FQDN, with an explicit, actionable error."""

    try:
        return socket.gethostbyname(dc_fqdn)
    except socket.gaierror as error:
        raise DrscdumpError(
            'Could not resolve the DC name %r (%s). Pass --dc-ip explicitly; the '
            'DRS/endpoint-mapper traffic always goes to the IP.' % (dc_fqdn, error)) from error


def build_target(target_string: str, dc_ip: Optional[str] = None,
                 dc_host: Optional[str] = None, domain: Optional[str] = None,
                 timeout: float = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES,
                 no_samr: bool = False, kerberos: bool = True,
                 ccache: Optional[str] = None,
                 kdc_host: Optional[str] = None) -> Target:
    """Parse ``[domain/]username[@dc-fqdn]`` and fill in the blanks."""

    parsed_domain, username, parsed_dc = split_target_string(target_string)
    resolved_domain = (domain or parsed_domain or '').strip()
    resolved_dc_fqdn = (dc_host or parsed_dc or '').strip()
    if not resolved_dc_fqdn:
        raise DrscdumpError(
            'No DC host given: use "domain/username@dc-fqdn" as the target or '
            'pass -dc-host. The FQDN is required because the Kerberos SPN is '
            'host/<dc-fqdn>.')
    if not username:
        raise DrscdumpError('No username given in target %r.' % target_string)
    if not resolved_domain:
        resolved_domain = '.'.join(resolved_dc_fqdn.split('.')[1:]) or resolved_dc_fqdn
    resolved_ip = dc_ip or resolve_dc_ip(resolved_dc_fqdn)

    return Target(
        dc_fqdn=resolved_dc_fqdn,
        dc_ip=resolved_ip,
        domain=resolved_domain,
        username=username,
        kerberos=kerberos,
        ccache=ccache,
        kdc_host=kdc_host or resolved_ip,
        timeout=float(timeout),
        retries=max(1, int(retries)),
        no_samr=no_samr,
    )


def split_target_string(value: str):
    """Split stock-style ``[domain/]username[@dc-fqdn]`` into three parts."""

    value = (value or '').strip()
    if not value:
        return '', '', ''
    dc_fqdn = ''
    if '@' in value:
        value, dc_fqdn = value.rsplit('@', 1)
    domain = ''
    username = value
    if '\\' in value:
        domain, username = value.split('\\', 1)
    elif '/' in value:
        domain, username = value.split('/', 1)
    return domain.strip(), username.strip(), dc_fqdn.strip()
