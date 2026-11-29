"""Allow ``python -m drscdump``; same as the ``drscdump`` console script."""

import sys

from .cli import main

if __name__ == '__main__':
    sys.exit(main())
