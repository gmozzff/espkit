"""Allow running espkit via `python -m espkit`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
