"""Synthetic 3DS images for the test suite.

Everything here is written from the format documentation, independently of the
code under test, so a mistake in the tool shows up as a failed round trip. The
keys are made up; no Nintendo key material appears anywhere in this repository.
"""

from __future__ import annotations

from hashlib import sha256

from Crypto.Cipher import AES

MEDIA_UNIT = 0x200
BLOCK = 0x10
HARDWARE_CONSTANT = bytes.fromhex("1ff9e9aac5fe0408024591dc5d52768a")
SLOT_FOR_METHOD = {0x00: 0x2C, 0x01: 0x25, 0x0A: 0x18, 0x0B: 0x1B}

TEST_KEYS = {
    0x2C: bytes.fromhex("000102030405060708090A0B0C0D0E0F"),
    0x25: bytes.fromhex("101112131415161718191A1B1C1D1E1F"),
    0x18: bytes.fromhex("202122232425262728292A2B2C2D2E2F"),
    0x1B: bytes.fromhex("303132333435363738393A3B3C3D3E3F"),
    0x3D: bytes.fromhex("404142434445464748494A4B4C4D4E4F"),
}
FIXED_SYSTEM_KEY = bytes.fromhex("505152535455565758595A5B5C5D5E5F")


def scramble(key_x: bytes, key_y: bytes) -> bytes:
    width = 128
    mask = (1 << width) - 1

    def rol(value: int, bits: int) -> int:
        return ((value << bits) | (value >> (width - bits))) & mask

    x = int.from_bytes(key_x, "big")
    y = int.from_bytes(key_y, "big")
    c = int.from_bytes(HARDWARE_CONSTANT, "big")
    return rol((rol(x, 2) ^ y) + c, 87).to_bytes(BLOCK, "big")


def ctr(data: bytes, key: bytes, title_id: int, counter: int) -> bytes:
    cipher = AES.new(key, AES.MODE_CTR, nonce=title_id.to_bytes(8, "big"), initial_value=counter)
    return cipher.encrypt(data)


def cbc(data: bytes, key: bytes, iv: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv=iv).encrypt(data)


def exefs_table(files: dict[str, bytes]) -> bytes:
    table = bytearray(0x200)
    offset = 0
    for index, (name, payload) in enumerate(files.items()):
        entry = index * 0x10
        table[entry : entry + 8] = name.encode("ascii").ljust(8, b"\x00")
        table[entry + 8 : entry + 12] = offset.to_bytes(4, "little")
        table[entry + 12 : entry + 16] = len(payload).to_bytes(4, "little")
        offset += len(payload)
    return bytes(table)


def build_ncch(
    *,
    title_id: int = 0x000400000F700100,
    key_y: bytes = bytes.fromhex("AABBCCDDEEFF00112233445566778899"),
    crypto_method: int = 0x00,
    fixed_key: bool = False,
    exheader: bytes = b"\x11" * 0x400,
    exefs_files: dict[str, bytes] | None = None,
    romfs: bytes = b"\x33" * 0x800,
    no_crypto: bool = False,
    uses_seed: bool = False,
    seed_verify_value: bytes = b"\x00" * 4,
    derive_key_y: bytes | None = None,
) -> bytes:
    """Build one NCCH, encrypted the way the 3DS would."""
    files = exefs_files if exefs_files is not None else {
        ".code": bytes(range(256)) * 4,
        "icon": b"\x44" * 0x100,
    }
    table = exefs_table(files)
    exefs_payload = table + b"".join(files.values())
    exefs_size = _align(len(exefs_payload))

    exefs_offset = 0x1000
    romfs_offset = exefs_offset + exefs_size
    total = romfs_offset + _align(len(romfs))

    image = bytearray(total)
    image[0:0x10] = key_y
    image[0x100:0x104] = b"NCCH"
    image[0x104:0x108] = (total // MEDIA_UNIT).to_bytes(4, "little")
    image[0x108:0x110] = (0x000400000F7000).to_bytes(8, "little")
    image[0x118:0x120] = title_id.to_bytes(8, "little")
    image[0x120:0x130] = b"CTR-P-TEST\x00\x00\x00\x00\x00\x00"
    image[0x180:0x184] = len(exheader).to_bytes(4, "little")
    image[0x1A0:0x1A4] = (exefs_offset // MEDIA_UNIT).to_bytes(4, "little")
    image[0x1A4:0x1A8] = (exefs_size // MEDIA_UNIT).to_bytes(4, "little")
    image[0x1B0:0x1B4] = (romfs_offset // MEDIA_UNIT).to_bytes(4, "little")
    image[0x1B4:0x1B8] = (_align(len(romfs)) // MEDIA_UNIT).to_bytes(4, "little")
    image[0x1C0:0x1C4] = seed_verify_value
    flags = bytearray(8)
    flags[3] = crypto_method
    if fixed_key:
        flags[7] |= 0x01
    if no_crypto:
        flags[7] |= 0x04
    if uses_seed:
        flags[7] |= 0x20
    image[0x188:0x190] = flags

    image[0x200 : 0x200 + len(exheader)] = exheader
    image[exefs_offset : exefs_offset + len(exefs_payload)] = exefs_payload
    image[romfs_offset : romfs_offset + len(romfs)] = romfs

    if not no_crypto:
        # `derive_key_y` lets a test encrypt under a seed-derived KeyY while the
        # header still carries the original one, which is what the 3DS stores.
        effective_key_y = derive_key_y or key_y
        if fixed_key:
            menu_key = content_key = bytes(16)
        else:
            menu_key = scramble(TEST_KEYS[0x2C], effective_key_y)
            content_key = scramble(TEST_KEYS[SLOT_FOR_METHOD[crypto_method]], effective_key_y)
        _apply(image, 0x200, len(exheader), menu_key, title_id, 1)
        _apply(image, exefs_offset, 0x200, menu_key, title_id, 2)
        for name, payload in files.items():
            entry_offset = _entry_offset(table, name)
            key = menu_key if name in ("icon", "banner") else content_key
            counter = 2 + (0x200 + entry_offset) // BLOCK
            _apply(image, exefs_offset + 0x200 + entry_offset, len(payload), key, title_id, counter)
        _apply(image, romfs_offset, len(romfs), content_key, title_id, 3)
    return bytes(image)


def build_ncsd(partitions: list[bytes], *, media_id: int = 0x000400000F700000) -> bytes:
    """Wrap NCCH images into an NCSD container, backup header included."""
    header = bytearray(0x200)
    header[0x100:0x104] = b"NCSD"
    header[0x108:0x110] = media_id.to_bytes(8, "little")
    offsets: list[int] = []
    cursor = 0x4000
    for index, image in enumerate(partitions):
        offsets.append(cursor)
        entry = 0x120 + index * 8
        header[entry : entry + 4] = (cursor // MEDIA_UNIT).to_bytes(4, "little")
        header[entry + 4 : entry + 8] = (_align(len(image)) // MEDIA_UNIT).to_bytes(4, "little")
        ids = 0x190 + index * 8
        header[ids : ids + 8] = (0x000400000F700000 + index).to_bytes(8, "little")
        cursor += _align(len(image))

    total = cursor
    image = bytearray(total)
    image[0:0x200] = header
    image[0x200:0x400] = header  # backup header; its magic lands at 0x300
    image[0x104:0x108] = (total // MEDIA_UNIT).to_bytes(4, "little")
    image[0x304:0x308] = (total // MEDIA_UNIT).to_bytes(4, "little")
    for offset, ncch in zip(offsets, partitions):
        image[offset : offset + len(ncch)] = ncch
    return bytes(image)


def pad_ncsd(image: bytes, extra_bytes: int = 4 * 1024 * 1024) -> bytes:
    """Grow an NCSD to a realistic cart size: 0xFF padding up to a larger media size.

    Retail carts declare more media than their last partition uses; this models
    that so trim/pad can be exercised without a real cartridge dump.
    """
    data = bytearray(image)
    total = _align(len(data) + extra_bytes)
    for offset in (0x104, 0x304):  # header and backup header media size
        data[offset : offset + 4] = (total // MEDIA_UNIT).to_bytes(4, "little")
    data.extend(b"\xFF" * (total - len(data)))
    return bytes(data)


def build_cia(
    contents: list[bytes],
    *,
    title_id: int = 0x000400000F700100,
    title_key: bytes = bytes.fromhex("606162636465666768696A6B6C6D6E6F"),
    common_key: bytes = TEST_KEYS[0x3D],
) -> bytes:
    """Build a CIA with an encrypted ticket and CBC-encrypted contents."""
    ticket = bytearray(0x350)
    ticket[0x1DC:0x1E4] = title_id.to_bytes(8, "big")
    ticket[0x1BF:0x1CF] = cbc(title_key, common_key, title_id.to_bytes(8, "big") + bytes(8))

    tmd = bytearray(0xB34)
    tmd[0x1A2:0x1A4] = len(contents).to_bytes(2, "big")
    chunk_start = len(tmd) - len(contents) * 0x30
    total = 0
    for index, payload in enumerate(contents):
        record = chunk_start + index * 0x30
        tmd[record + 0x04 : record + 0x06] = index.to_bytes(2, "little")
        tmd[record + 0x08 : record + 0x10] = len(payload).to_bytes(8, "little")
        total += len(payload)

    header = bytearray(0x2020)
    header[0x00:0x04] = (0x2020).to_bytes(4, "little")
    header[0x0C:0x10] = len(ticket).to_bytes(4, "little")
    header[0x10:0x14] = len(tmd).to_bytes(4, "little")
    header[0x18:0x20] = total.to_bytes(8, "little")
    mask = 0
    for index in range(len(contents)):
        mask |= 1 << index
    header[0x20:0x24] = mask.to_bytes(4, "little")

    body = bytearray()
    for index, payload in enumerate(contents):
        if title_key == bytes(16):
            body += payload  # an all-zero title key means no content-layer crypto
        else:
            body += cbc(payload, title_key, index.to_bytes(2, "big") + bytes(14))
    return bytes(header) + bytes(ticket) + bytes(tmd) + bytes(body)


def write_keys(path, *, include_common: bool = True) -> str:
    lines = [
        f"slot0x{slot:02X}KeyX = {value.hex()}"
        for slot, value in TEST_KEYS.items()
        if include_common or slot != 0x3D
    ]
    lines.append(f"fixedSystemKey = {FIXED_SYSTEM_KEY.hex()}")
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def build_seeddb(seeds: dict[int, bytes]) -> bytes:
    header = len(seeds).to_bytes(4, "little") + bytes(0x0C)
    body = bytearray()
    for title_id, seed in seeds.items():
        body += title_id.to_bytes(8, "little") + seed + bytes(8)
    return header + bytes(body)


def seed_verify(seed: bytes, title_id: int) -> bytes:
    return sha256(seed + title_id.to_bytes(8, "little")).digest()[:4]


def _apply(image: bytearray, offset: int, size: int, key: bytes, title_id: int, counter: int) -> None:
    block = bytes(image[offset : offset + size])
    image[offset : offset + size] = ctr(block, key, title_id, counter)


def _entry_offset(table: bytes, name: str) -> int:
    for index in range(10):
        entry = index * 0x10
        if table[entry : entry + 8].rstrip(b"\x00").decode("ascii", "replace") == name:
            return int.from_bytes(table[entry + 8 : entry + 12], "little")
    raise AssertionError(f"{name} not in table")


def _align(size: int, unit: int = MEDIA_UNIT) -> int:
    return (size + unit - 1) // unit * unit


SMDH_LANGUAGES = 16


def build_smdh(
    *,
    short: str = "Test Game",
    long: str = "Test Game — a fixture",
    publisher: str = "OpenROMs",
    language: int = 1,
) -> bytes:
    """A 0x5B80-byte SMDH with the same title in every language slot."""
    data = bytearray(0x5B80)
    data[0:4] = b"SMDH"
    for index in range(SMDH_LANGUAGES):
        start = 0x08 + index * 0x200
        data[start : start + 0x80] = _utf16(short, 0x40)
        data[start + 0x80 : start + 0x180] = _utf16(long, 0x80)
        data[start + 0x180 : start + 0x200] = _utf16(publisher, 0x40)
    if language != 1:
        # Leave only the chosen language filled in, to exercise the fallback.
        for index in range(SMDH_LANGUAGES):
            if index == language:
                continue
            start = 0x08 + index * 0x200
            data[start : start + 0x200] = bytes(0x200)
    return bytes(data)


def _utf16(text: str, chars: int) -> bytes:
    return text.encode("utf-16-le")[: chars * 2].ljust(chars * 2, b"\x00")
