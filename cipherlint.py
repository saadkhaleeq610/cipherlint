#!/usr/bin/env python3
"""CipherLint entry point.

    python cipherlint.py <folder | file | GitHub URL> [--mode security|optimize|strict]
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cipherlint.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
