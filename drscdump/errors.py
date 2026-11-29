"""Exceptions raised by drscdump.

Everything that is an expected, operator-facing failure is reported as a
:class:`DrscdumpError` so that the CLI can turn it into a clean log line and a
non-zero exit code instead of a traceback.
"""


class DrscdumpError(Exception):
    """A recoverable, operator-facing error (bad credential, filtered port, ...)."""
