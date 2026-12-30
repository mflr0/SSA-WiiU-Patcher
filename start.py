# PyInstaller needs a script, not a package
import sys

from ssa_patcher.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
