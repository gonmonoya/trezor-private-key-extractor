#!/usr/bin/env python3
"""Console entry point for the trezor-private-key tool."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lib"))

from trezorprivate.engine import main

if __name__ == "__main__":
    sys.exit(main())
