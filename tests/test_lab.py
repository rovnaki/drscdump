"""Integration / acceptance tests against the live lab.

Everything here is opt-in: set ``DRSCDUMP_LAB=1`` plus the coordinates of a lab
DC (``DRSCDUMP_LAB_DC_IP``, ``DRSCDUMP_LAB_CCACHE``, ``DRSCDUMP_LAB_TARGET``).
The DC is expected to be reachable over Kerberos (88), the endpoint mapper (135)
and the dynamic DRS port, while SMB (445) and LDAP (389/636) are filtered -
exactly the scenario drscdump exists for.
"""

import os
import re
import shutil
import socket
import subprocess

import pytest

LAB = os.environ.get('DRSCDUMP_LAB') == '1'
DC_IP = os.environ.get('DRSCDUMP_LAB_DC_IP', '')
CCACHE = os.environ.get('DRSCDUMP_LAB_CCACHE', '')
TARGET = os.environ.get('DRSCDUMP_LAB_TARGET', '')
LAB_CONFIGURED = LAB and all((DC_IP, CCACHE, TARGET))
FORBIDDEN_PORTS = {445, 389, 636}

pytestmark = pytest.mark.skipif(
    not LAB_CONFIGURED,
    reason='set DRSCDUMP_LAB=1 and DRSCDUMP_LAB_DC_IP/DRSCDUMP_LAB_CCACHE/'
           'DRSCDUMP_LAB_TARGET to run the live-lab tests')


def _env():
    env = dict(os.environ)
    env['KRB5CCNAME'] = CCACHE
    return env


def _drscdump():
    path = shutil.which('drscdump')
    if not path:
        pytest.skip('drscdump console script not on PATH')
    return path


def _run(*extra):
    command = [_drscdump(), '-k', '-no-pass', '-dc-ip', DC_IP, *extra, TARGET]
    return subprocess.run(command, capture_output=True, text=True, env=_env(),
                          timeout=120)


def test_command_a_just_dc_user_krbtgt():
    result = _run('-just-dc-user', 'krbtgt')
    assert result.returncode == 0, result.stdout + result.stderr
    # secretdump-compatible hash line: domain\uid:rid:lmhash:nthash:::
    assert re.search(r'^krbtgt:502:[0-9a-f]{32}:[0-9a-f]{32}:::$',
                     result.stdout, re.MULTILINE), result.stdout
    # Kerberos keys grabbed section
    assert 'Kerberos keys grabbed' in result.stdout
    assert re.search(r'^krbtgt:aes256-cts-hmac-sha1-96:[0-9a-f]{64}$',
                     result.stdout, re.MULTILINE), result.stdout
    assert re.search(r'^krbtgt:aes128-cts-hmac-sha1-96:[0-9a-f]{32}$',
                     result.stdout, re.MULTILINE), result.stdout
    # History is auto-enabled for krbtgt; the *line* only exists if the DC
    # retains a distinct previous password (this lab's krbtgt object stores a
    # single history entry equal to the current hash, so nothing is printed).
    # Either way the run must not fail, and if a line is printed it must look
    # like secretsdump's.
    assert not re.search(r'^\[-\]', result.stdout, re.MULTILINE), result.stdout
    for line in re.findall(r'^krbtgt_history\d+:.*$', result.stdout, re.MULTILINE):
        assert re.match(r'^krbtgt_history\d+:502:[0-9a-f]{32}:[0-9a-f]{32}:::$', line), line


def test_history_mechanics_on_user_with_previous_password():
    """Password history is real: a rotated user password must be printed."""
    result = _run('-history', '-just-dc-user', 'Administrator')
    assert result.returncode == 0, result.stdout + result.stderr
    assert re.search(r'^Administrator:500:[0-9a-f]{32}:[0-9a-f]{32}:::$',
                     result.stdout, re.MULTILINE), result.stdout
    assert re.search(r'^Administrator_history0:500:[0-9a-f]{32}:[0-9a-f]{32}:::$',
                     result.stdout, re.MULTILINE), result.stdout


def test_command_c_full_ntlm_dump():
    result = _run('-just-dc', '-just-dc-ntlm')
    assert result.returncode == 0, result.stdout + result.stderr
    users = re.findall(r'^([^:\s]+):\d+:[0-9a-f]{32}:[0-9a-f]{32}:::$',
                       result.stdout, re.MULTILINE)
    lowered = {user.lower() for user in users}
    for expected in ('administrator', 'krbtgt'):
        assert expected in lowered, (expected, users)
    assert any(user.endswith('$') for user in lowered), users
    assert not re.search(r'^\[-\]', result.stdout, re.MULTILINE)


def test_no_smb_or_ldap_connections_end_to_end(monkeypatch, capsys):
    """Command A must succeed with connect() to 445/389/636 made fatal."""
    real_connect = socket.socket.connect

    def guarded_connect(self, address):
        if isinstance(address, tuple) and len(address) == 2 and \
                address[1] in FORBIDDEN_PORTS:
            raise AssertionError(
                'drscdump tried to connect to forbidden port %s' % (address,))
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, 'connect', guarded_connect)
    monkeypatch.setenv('KRB5CCNAME', CCACHE)

    from drscdump.cli import main

    code = main(['-k', '-no-pass', '-dc-ip', DC_IP,
                 '-just-dc-user', 'krbtgt', TARGET])
    out = capsys.readouterr().out
    assert code == 0, out
    assert re.search(r'^krbtgt:502:[0-9a-f]{32}:[0-9a-f]{32}:::$', out,
                     re.MULTILINE), out


def test_strace_has_no_445_389_636_connect(tmp_path):
    strace = shutil.which('strace')
    if not strace:
        pytest.skip('strace not installed')
    trace = tmp_path / 'drsc.trace'
    command = [strace, '-f', '-e', 'trace=connect', '-o', str(trace),
               _drscdump(), '-k', '-no-pass', '-dc-ip', DC_IP,
               '-just-dc-user', 'krbtgt', TARGET]
    result = subprocess.run(command, capture_output=True, text=True,
                            env=_env(), timeout=180)
    assert result.returncode == 0, result.stdout + result.stderr
    text = trace.read_text(errors='replace')
    for port in ('445', '389', '636'):
        assert 'htons(%s)' % port not in text, 'connected to port %s:\n%s' % (
            port, text)
