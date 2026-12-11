#!/usr/bin/env python3
"""Decrypt a 3DS image: ``python3 decrypt.py GAME.3ds``."""

from __future__ import annotations

import sys

from d3dse.cli import main

if __name__ == "__main__":
    sys.exit(main(["decrypt", *sys.argv[1:]]))
