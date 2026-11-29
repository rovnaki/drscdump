"""drscdump - impacket-secretsdump's ``-just-dc*`` family over DRSUAPI only.

No SMB (TCP/445), no LDAP (TCP/389/636), no NTDS.dit copy, no VSS.  The only
network services used are the KDC (TCP/88), the endpoint mapper (TCP/135) and
the dynamic DRS/SAMR ports that the endpoint mapper returns.

The Kerberos service ticket used for the RPC bind is requested for
``host/<dc-fqdn>``; the ccache (or AS-REQ) only ever supplies the TGT.

Experimental tool, MIT licensed, vibe-coded with DeepSeek V4.1 Flash.

Public entry point: :func:`drscdump.cli.main`.
"""

__version__ = '1.0.0'

__all__ = ['__version__']
