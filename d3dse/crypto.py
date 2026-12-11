"""AES plumbing for 3DS media: key scrambling, CTR streams and CBC helpers."""

from __future__ import annotations

from Crypto.Cipher import AES

# The AES engine's public hardware constant. This is a published part of the
# key-scrambling algorithm (3dbrew: NCCH), not key material.
HARDWARE_CONSTANT = bytes.fromhex("1ff9e9aac5fe0408024591dc5d52768a")

# Crypto method byte (NCCH flags[3]) -> KeyX slot used for RomFS and the
# non-icon/banner ExeFS files (in practice .code and .firm).
SLOT_FOR_CRYPTO_METHOD = {0x00: 0x2C, 0x01: 0x25, 0x0A: 0x18, 0x0B: 0x1B}

# The "menu info" group (ExHeader, ExeFS filename table, icon, banner) always
# uses the original NCCH slot.
MAIN_KEY_SLOT = 0x2C

BLOCK = 0x10


def rol(value: int, bits: int, width: int = 128) -> int:
    """Rotate ``value`` left by ``bits`` inside ``width`` bits."""
    bits %= width
    mask = (1 << width) - 1
    value &= mask
    return ((value << bits) | (value >> (width - bits))) & mask


def scramble(key_x: bytes, key_y: bytes, constant: bytes = HARDWARE_CONSTANT) -> bytes:
    """Derive the normal key from KeyX/KeyY the way the AES engine does."""
    if len(key_x) != BLOCK or len(key_y) != BLOCK or len(constant) != BLOCK:
        raise ValueError("key scrambling needs three 16-byte inputs")
    x = int.from_bytes(key_x, "big")
    y = int.from_bytes(key_y, "big")
    c = int.from_bytes(constant, "big")
    normal = rol((rol(x, 2) ^ y) + c, 87)
    return normal.to_bytes(BLOCK, "big")


def ctr_stream(key: bytes, title_id: int, counter: int, byte_offset: int = 0):
    """AES-CTR cipher for one section.

    The 3DS counter block is ``title id`` (8 bytes, big endian) followed by a
    64-bit block counter; a section's counter starts at 1 (ExHeader), 2 (ExeFS)
    or 3 (RomFS) plus the offset into the section in 16-byte blocks.
    """
    if len(key) != BLOCK:
        raise ValueError("AES-128 needs a 16-byte key")
    return AES.new(
        key,
        AES.MODE_CTR,
        nonce=title_id.to_bytes(8, "big"),
        initial_value=counter + byte_offset // BLOCK,
    )


def cbc_title_key(common_key: bytes, title_id: int, encrypted: bytes) -> bytes:
    """Decrypt a ticket's 16-byte title key with the console common key."""
    cipher = AES.new(common_key, AES.MODE_CBC, iv=title_id.to_bytes(8, "big") + bytes(8))
    return cipher.decrypt(encrypted)


def cbc_title_key_encrypt(common_key: bytes, title_id: int, title_key: bytes) -> bytes:
    """Inverse of :func:`cbc_title_key`, used when re-encrypting a CIA."""
    cipher = AES.new(common_key, AES.MODE_CBC, iv=title_id.to_bytes(8, "big") + bytes(8))
    return cipher.encrypt(title_key)


def cbc_content(title_key: bytes, index: int, data: bytes, *, encrypt: bool = False) -> bytes:
    """CIA content-layer AES-CBC; the IV is the content index."""
    cipher = AES.new(title_key, AES.MODE_CBC, iv=index.to_bytes(2, "big") + bytes(14))
    return cipher.encrypt(data) if encrypt else cipher.decrypt(data)
