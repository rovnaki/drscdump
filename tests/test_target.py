"""Unit tests for target parsing and ccache TGT selection (no network)."""

import os
import time

import pytest

from drscdump import target as target_mod
from drscdump.errors import DrscdumpError
from drscdump.target import (
    check_tgt_expiry,
    find_tgt_credential,
    format_epoch,
    load_ccache_tickets,
    load_password_tickets,
    split_target_string,
)


class _Principal:
    def __init__(self, text):
        self._text = text

    def prettyPrint(self):  # noqa: N802 - impacket naming
        return self._text.encode('utf-8')


class _Cred:
    def __init__(self, server, client='user@REALM', endtime=None, tgt=None):
        self._server = server
        self._client = client
        self._endtime = endtime
        self._tgt = tgt

    def __getitem__(self, key):
        if key == 'server':
            return _Principal(self._server)
        if key == 'client':
            return _Principal(self._client)
        if key == 'time':
            return {'authtime': 0, 'starttime': 0, 'endtime': self._endtime,
                    'renew_till': 0}
        raise KeyError(key)

    def toTGT(self):  # noqa: N802 - impacket naming
        if self._tgt is None:
            raise RuntimeError('no tgt')
        return self._tgt


class _FakeCache:
    def __init__(self, credentials, realm=b'REALM'):
        self.credentials = credentials
        self.principal = type('P', (), {'realm': {'data': realm}})()


def test_format_epoch_is_utc():
    # A raw ccache epoch is always UTC; pretty-printers that render local time
    # are a trap this tool deliberately avoids.
    assert format_epoch(0) == '1970-01-01T00:00:00Z'
    assert format_epoch(1795975018) == '2026-11-29T17:56:58Z'
    assert format_epoch(None) == 'n/a'


def test_check_tgt_expiry_expired_and_valid():
    now = 1_800_000_000.0
    with pytest.raises(DrscdumpError) as error:
        check_tgt_expiry(int(now) - 60, now=now, label='TGT for dc01$')
    message = str(error.value)
    assert 'expired' in message and 'TGT for dc01$' in message
    check_tgt_expiry(int(now) + 60, now=now)
    check_tgt_expiry(None, now=now)  # unknown expiry is not fatal


def test_find_tgt_credential_prefers_exact_krbtgt():
    cross = _Cred('krbtgt/OTHER.REALM@REALM')
    exact = _Cred('krbtgt/REALM@REALM')
    assert find_tgt_credential([cross, exact], 'REALM') is exact
    # The realm comparison must be case insensitive.
    assert find_tgt_credential([_Cred('krbtgt/realm@REALM')], 'realm') is not None
    assert find_tgt_credential([_Cred('host/dc01.realm@REALM')], 'REALM') is None


def test_load_ccache_tickets_missing_and_unparsable(tmp_path):
    with pytest.raises(DrscdumpError) as error:
        load_ccache_tickets(str(tmp_path / 'missing.ccache'))
    assert 'does not exist' in str(error.value)

    bogus = tmp_path / 'bogus.ccache'
    bogus.write_bytes(b'this is not a ccache')
    with pytest.raises(DrscdumpError) as error:
        load_ccache_tickets(str(bogus))
    assert 'Cannot parse' in str(error.value)


def test_load_ccache_tickets_no_krbtgt(monkeypatch, tmp_path):
    cache_file = tmp_path / 'cache'
    cache_file.write_bytes(b'x')
    monkeypatch.setattr(
        target_mod.CCache, 'loadFile',
        staticmethod(lambda path: _FakeCache([_Cred('host/dc01.realm@REALM')])))
    with pytest.raises(DrscdumpError) as error:
        load_ccache_tickets(str(cache_file), domain='REALM')
    message = str(error.value)
    assert 'no TGT' in message
    assert 'host/dc01.realm@REALM' in message  # lists what was found


def test_load_ccache_tickets_valid(monkeypatch, tmp_path):
    cache_file = tmp_path / 'cache'
    cache_file.write_bytes(b'x')
    future = int(time.time()) + 3600
    tgt = {'KDC_REP': b'rep', 'cipher': 'cipher', 'sessionKey': 'session'}
    credential = _Cred('krbtgt/REALM@REALM', client='dc01$@REALM',
                       endtime=future, tgt=tgt)
    monkeypatch.setattr(target_mod.CCache, 'loadFile',
                        staticmethod(lambda path: _FakeCache([credential])))

    material = load_ccache_tickets(str(cache_file), domain='REALM',
                                   dc_fqdn='dc01.realm')
    assert material.realm == 'REALM'
    assert material.username == 'dc01$'
    assert material.tgt is tgt
    assert material.tgs is None
    assert material.tgt_endtime == future
    assert material.source.startswith('ccache:')


def test_load_ccache_tickets_expired(monkeypatch, tmp_path):
    cache_file = tmp_path / 'cache'
    cache_file.write_bytes(b'x')
    old = int(time.time()) - 3600
    credential = _Cred('krbtgt/REALM@REALM', endtime=old,
                       tgt={'KDC_REP': b'rep', 'cipher': 'c', 'sessionKey': 's'})
    monkeypatch.setattr(target_mod.CCache, 'loadFile',
                        staticmethod(lambda path: _FakeCache([credential])))
    with pytest.raises(DrscdumpError) as error:
        load_ccache_tickets(str(cache_file), domain='REALM')
    assert 'expired' in str(error.value)


def test_load_ccache_tickets_uses_env(monkeypatch, tmp_path):
    cache_file = tmp_path / 'env-cache'
    cache_file.write_bytes(b'x')
    future = int(time.time()) + 3600
    credential = _Cred('krbtgt/REALM@REALM', client='alice@REALM',
                       endtime=future, tgt={'KDC_REP': b'r', 'cipher': 'c',
                                            'sessionKey': 's'})
    monkeypatch.setattr(target_mod.CCache, 'loadFile',
                        staticmethod(lambda path: _FakeCache([credential])))
    monkeypatch.setenv('KRB5CCNAME', str(cache_file))
    material = load_ccache_tickets(domain='REALM')
    assert material.username == 'alice'
    assert str(cache_file) in material.source


def test_load_password_tickets_wraps_as_req_failure(monkeypatch):
    from impacket.krb5 import kerberosv5

    class _FakeKerberosError(kerberosv5.KerberosError):
        def __init__(self):  # noqa: D107 - bypass flaky ASN.1 construction
            pass

        def getErrorCode(self):  # noqa: N802
            return 24

        def getErrorString(self):
            return 'PREAUTH_FAILED'

    def boom(*args, **kwargs):
        raise _FakeKerberosError()

    monkeypatch.setattr(target_mod, 'getKerberosTGT', boom)
    with pytest.raises(DrscdumpError) as error:
        load_password_tickets('alice', 'wrong', 'REALM', kdc_host='10.0.0.1')
    message = str(error.value)
    assert 'AS-REQ' in message and '24' in message and '10.0.0.1' in message


def test_load_password_tickets_requires_username_and_domain():
    with pytest.raises(DrscdumpError):
        load_password_tickets('', 'pw', 'REALM')
    with pytest.raises(DrscdumpError):
        load_password_tickets('alice', 'pw', '')


def test_split_target_string_variants():
    assert split_target_string('DOMAIN/alice@dc01.domain.tld') == (
        'DOMAIN', 'alice', 'dc01.domain.tld')
    assert split_target_string('alice@dc01.domain.tld') == (
        '', 'alice', 'dc01.domain.tld')
    assert split_target_string('DOMAIN\\alice') == ('DOMAIN', 'alice', '')
    assert split_target_string('alice') == ('', 'alice', '')
    assert split_target_string('') == ('', '', '')


def test_real_ccache_if_configured():
    path = os.environ.get('DRSCDUMP_LAB_CCACHE', '')
    if not path or not os.path.isfile(path):
        pytest.skip('set DRSCDUMP_LAB_CCACHE to a real ccache to run this test')
    material = load_ccache_tickets(path)
    assert material.realm
    assert material.username
    assert material.tgt['KDC_REP']
