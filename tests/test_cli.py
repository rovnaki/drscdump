"""Unit tests for CLI parsing and early validation (no network)."""

import pytest

from drscdump import cli


def _parse(argv):
    return cli.build_arg_parser().parse_args(argv)


def test_parser_mirrors_secretsdump_switches():
    args = _parse(['EXAMPLE.CORP/dc01$@dc01.corp.example', '-k',
                   '-no-pass', '-just-dc-user', 'krbtgt',
                   '-dc-ip', '192.0.2.10', '-history', '-outputfile', 'out',
                   '-debug', '-ts'])
    assert args.target == 'EXAMPLE.CORP/dc01$@dc01.corp.example'
    assert args.k is True and args.no_pass is True
    assert args.just_dc_user == 'krbtgt'
    assert args.dc_ip == '192.0.2.10'
    assert args.history is True and args.outputfile == 'out'
    assert args.debug is True and args.ts is True


def test_parser_defaults():
    args = _parse(['-just-dc', '-dc-ip', '192.0.2.1'])
    assert args.timeout == cli.DEFAULT_TIMEOUT
    assert args.retries == cli.DEFAULT_RETRIES
    assert args.no_samr is False
    assert args.hashes == '' and args.aes_key == ''
    assert args.ccache is None


def test_parser_accepts_hash_aes_and_ccache():
    args = _parse(['-k', '--ccache', '/tmp/c', '-aesKey', 'aa' * 32,
                   'alice@dc.corp', '-just-dc-ntlm'])
    assert args.ccache == '/tmp/c'
    assert args.aes_key == 'aa' * 32
    assert args.just_dc_ntlm is True


def test_no_mode_is_rejected(capsys):
    assert cli.main(['alice@dc.corp', '-dc-ip', '192.0.2.1']) == 2
    captured = capsys.readouterr()
    assert 'one of -just-dc' in captured.err + captured.out


@pytest.mark.parametrize('flag', ['-sam', '-security', '-system', '-ntds',
                                  '-use-vss', '-exec', '-smbexec', '-wmiexec',
                                  '-ldapfilter'])
def test_smb_only_flags_are_rejected(flag, capsys):
    argv = ['-just-dc', '-dc-ip', '192.0.2.1', 'alice@dc.corp', flag]
    if flag == '-ldapfilter':
        argv = ['-just-dc', '-dc-ip', '192.0.2.1', 'alice@dc.corp', flag,
                '(objectClass=user)']
    assert cli.main(argv) == 2
    out = ''.join(capsys.readouterr())
    assert 'unsupported: this tool is DRSUAPI-only' in out


def test_no_samr_requires_single_user(capsys):
    assert cli.main(['-just-dc', '-no-samr', '-dc-ip', '192.0.2.1',
                     'alice@dc.corp']) == 2
    assert '--no-samr only supports -just-dc-user' in ''.join(capsys.readouterr())


def test_resolve_target_requires_fqdn(monkeypatch):
    monkeypatch.setattr(cli, 'resolve_dc_ip', lambda name: '192.0.2.1')
    args = _parse(['alice', '-just-dc', '-dc-ip', '192.0.2.1'])
    with pytest.raises(cli.DrscdumpError) as error:
        cli._resolve_target(args)
    assert 'No DC FQDN' in str(error.value)


def test_resolve_target_derives_domain_from_fqdn(monkeypatch):
    called = {}

    def fake_resolve(name):
        called['name'] = name
        return '192.0.2.99'

    monkeypatch.setattr(cli, 'resolve_dc_ip', fake_resolve)
    args = _parse(['alice@dc01.corp.example', '-just-dc'])
    dc_fqdn, dc_ip, domain, username = cli._resolve_target(args)
    assert (dc_fqdn, dc_ip, domain, username) == (
        'dc01.corp.example', '192.0.2.99', 'corp.example', 'alice')
    assert called['name'] == 'dc01.corp.example'


def test_resolve_target_prefers_explicit_dc_host_and_domain(monkeypatch):
    monkeypatch.setattr(cli, 'resolve_dc_ip', lambda name: '192.0.2.7')
    args = _parse(['EXAMPLE.CORP/dc01$', '-just-dc', '-dc-host',
                   'dc01.corp.example', '-dc-ip', '192.0.2.10'])
    assert cli._resolve_target(args) == (
        'dc01.corp.example', '192.0.2.10', 'EXAMPLE.CORP', 'dc01$')


def test_mode_name():
    assert cli._mode_name(_parse(['-just-dc-user', 'krbtgt'])) == 'single user krbtgt'
    assert cli._mode_name(_parse(['-just-dc-ntlm'])) == 'just-dc-ntlm'
    assert cli._mode_name(_parse(['-just-dc'])) == 'just-dc'
