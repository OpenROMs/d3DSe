#!/usr/bin/env python3
"""Unified CLI: ``python3 d3dse.py {decrypt,encrypt,info} ...``."""

from __future__ import annotations

import sys

from d3dse.cli import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
