#!/usr/bin/env python3
"""Re-encrypt a 3DS image: ``python3 encrypt.py GAME.decrypted.3ds``."""

from __future__ import annotations

import sys

from d3dse.cli import main

if __name__ == "__main__":
    sys.exit(main(["encrypt", *sys.argv[1:]]))
