"""d3DSe — a clean-room Nintendo 3DS image decryptor/encryptor.

The tool never ships key material. Every key is read at run time from a file the
user supplies (``--keys``, ``$D3DSE_KEYS`` or ``~/.3ds/aes_keys.txt``), and the
only constant embedded here is the public AES hardware constant that the key
scrambler itself needs.
"""

from __future__ import annotations

__version__ = "1.0.0"
__all__ = ["__version__"]
