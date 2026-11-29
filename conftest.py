import os
import sys

# The package lives in the source checkout; make `import drscdump` work no matter
# where pytest is invoked from (no installation step is required).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
