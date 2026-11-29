"""Unit tests for output formatting: hash lines and the Kerberos-keys section.

The goal is byte-identical output with impacket-secretsdump:-just-dc*, so these
tests pin the exact line shapes produced by impacket's own helpers.
"""

from impacket.examples.secretsdump import NTDSHashes

from drscdump.cli import SecretSink


def _emit(sink, secret_type, line):
    sink(secret_type, line)


def test_secret_sink_prints_hash_line_unchanged(capsys):
    sink = SecretSink()
    line = 'krbtgt:502:aad3b435b51404eeaad3b435b51404ee:2d7b3f5c1b45e2c72a4f8f4b1e8d0c1a:::'
    assert sink(NTDSHashes.SECRET_TYPE.NTDS, line) is None
    captured = capsys.readouterr()
    assert captured.out == line + '\n'
    assert sink.count('NTDS') == 1
    assert sink.total == 1


def test_secret_sink_history_lines(capsys):
    sink = SecretSink()
    line = 'krbtgt_history1:502:aad3b435b51404eeaad3b435b51404ee:' \
           '5f4dcc3b5aa765d61d8327deb882cf99:::'
    sink(NTDSHashes.SECRET_TYPE.NTDS, line)
    assert capsys.readouterr().out == line + '\n'
    assert sink.count('NTDS') == 1


def test_secret_sink_kerberos_keys_section(capsys):
    sink = SecretSink()
    key_lines = [
        'krbtgt:aes256-cts-hmac-sha1-96:aa' * 1,
        'krbtgt:aes128-cts-hmac-sha1-96:bb',
        'krbtgt:des-cbc-md5:cc',
    ]
    for line in key_lines:
        sink(NTDSHashes.SECRET_TYPE.NTDS_KERBEROS, line)
    out = capsys.readouterr().out.splitlines()
    assert out == key_lines
    assert sink.count('NTDS_KERBEROS') == 3
    assert sink.count('NTDS') == 0


def test_secret_sink_counts_by_kind(capsys):
    sink = SecretSink()
    sink(NTDSHashes.SECRET_TYPE.NTDS, 'a:1:b:c:::')
    sink(NTDSHashes.SECRET_TYPE.NTDS_KERBEROS, 'a:aes256-cts-hmac-sha1-96:00')
    sink(NTDSHashes.SECRET_TYPE.NTDS_CLEARTEXT, 'a:CLEARTEXT:secret')
    assert sink.counts == {'NTDS': 1, 'NTDS_KERBEROS': 1, 'NTDS_CLEARTEXT': 1}
    assert len(capsys.readouterr().out.splitlines()) == 3
