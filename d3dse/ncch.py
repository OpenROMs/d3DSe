"""NCCH crypto: the ExHeader, ExeFS and RomFS of one partition.

An NCCH is encrypted in three regions with two derived keys:

* the *menu info* group — ExHeader, the ExeFS filename table and the ``icon`` /
  ``banner`` files — uses KeyX from slot 0x2C;
* the *content* group — RomFS and every other ExeFS file (``.code``, ``.firm``) —
  uses the KeyX slot named by the crypto method byte;
* both keys are scrambled with the KeyY in the NCCH signature.

Section counters are 1 (ExHeader), 2 (ExeFS) and 3 (RomFS); a file inside ExeFS
starts at counter 2 plus its offset in 16-byte blocks.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256

from .crypto import MAIN_KEY_SLOT, SLOT_FOR_CRYPTO_METHOD, ctr_stream, scramble
from .errors import ImageError, MissingKeyError, SeedError
from .keys import KeyMaterial, SeedDb

MEDIA_UNIT = 0x200
EXEFS_HEADER_SIZE = 0x200
EXEFS_ENTRIES = 10
EXEFS_ENTRY_SIZE = 0x10
#: ExeFS files that stay on the 0x2C key even when the image uses a newer one.
EXEFS_MENU_FILES = frozenset({"icon", "banner"})

COUNTER_EXHEADER = 1
COUNTER_EXEFS = 2
COUNTER_ROMFS = 3

CHUNK = 1 << 20

FLAG_FIXED_KEY = 0x01
FLAG_NO_ROMFS = 0x02
FLAG_NO_CRYPTO = 0x04
FLAG_USES_SEED = 0x20


@dataclass(frozen=True)
class NcchFlags:
    crypto_method: int
    executable: bool
    fixed_key: bool
    no_romfs: bool
    no_crypto: bool
    uses_seed: bool

    @classmethod
    def from_bytes(cls, raw: bytes) -> "NcchFlags":
        if len(raw) != 8:
            raise ImageError("NCCH flags must be 8 bytes")
        return cls(
            crypto_method=raw[3],
            executable=bool(raw[5] & 0x02),
            fixed_key=bool(raw[7] & FLAG_FIXED_KEY),
            no_romfs=bool(raw[7] & FLAG_NO_ROMFS),
            no_crypto=bool(raw[7] & FLAG_NO_CRYPTO),
            uses_seed=bool(raw[7] & FLAG_USES_SEED),
        )

    def encode(self, raw: bytes, **changes: object) -> bytes:
        """Return the 8 flag bytes with individual bits rewritten."""
        out = bytearray(raw)
        if "crypto_method" in changes:
            out[3] = int(changes["crypto_method"])  # type: ignore[arg-type]
        bits = out[7]
        for name, mask in (
            ("fixed_key", FLAG_FIXED_KEY),
            ("no_romfs", FLAG_NO_ROMFS),
            ("no_crypto", FLAG_NO_CRYPTO),
            ("uses_seed", FLAG_USES_SEED),
        ):
            if name in changes:
                bits = (bits | mask) if changes[name] else (bits & ~mask)
        out[7] = bits
        return bytes(out)


@dataclass(frozen=True)
class ExefsEntry:
    name: str
    offset: int
    size: int


@dataclass(frozen=True)
class NcchHeader:
    raw: bytes
    content_size: int
    partition_id: int
    program_id: int
    product_code: str
    exheader_size: int
    raw_flags: bytes
    flags: NcchFlags
    exefs_offset: int
    exefs_size: int
    romfs_offset: int
    romfs_size: int
    seed_verify: bytes

    @classmethod
    def parse(cls, data: bytes) -> "NcchHeader":
        if len(data) < 0x200:
            raise ImageError("NCCH header is truncated (needs 0x200 bytes)")
        if data[0x100:0x104] != b"NCCH":
            raise ImageError("NCCH magic not found at 0x100")
        raw_flags = data[0x188:0x190]
        return cls(
            raw=data[:0x200],
            content_size=int.from_bytes(data[0x104:0x108], "little") * MEDIA_UNIT,
            partition_id=int.from_bytes(data[0x108:0x110], "little"),
            program_id=int.from_bytes(data[0x118:0x120], "little"),
            product_code=data[0x120:0x130].rstrip(b"\x00").decode("ascii", "replace"),
            exheader_size=int.from_bytes(data[0x180:0x184], "little"),
            raw_flags=raw_flags,
            flags=NcchFlags.from_bytes(raw_flags),
            exefs_offset=int.from_bytes(data[0x1A0:0x1A4], "little") * MEDIA_UNIT,
            exefs_size=int.from_bytes(data[0x1A4:0x1A8], "little") * MEDIA_UNIT,
            romfs_offset=int.from_bytes(data[0x1B0:0x1B4], "little") * MEDIA_UNIT,
            romfs_size=int.from_bytes(data[0x1B4:0x1B8], "little") * MEDIA_UNIT,
            seed_verify=data[0x1C0:0x1C4],
        )

    @property
    def title_id(self) -> int:
        return self.program_id

    @property
    def key_y(self) -> bytes:
        """KeyY is the first 16 bytes of the NCCH signature."""
        return self.raw[0:0x10]


@dataclass
class NcchReport:
    partition_id: int
    index: int | None
    action: str
    reason: str = ""
    crypto_method: int | None = None
    exheader_bytes: int = 0
    exefs_bytes: int = 0
    romfs_bytes: int = 0

    @property
    def changed(self) -> bool:
        return self.action in ("decrypted", "encrypted")

    def summary(self) -> str:
        if not self.changed:
            return f"skipped ({self.reason})"
        parts = []
        if self.exheader_bytes:
            parts.append(f"ExHeader {self.exheader_bytes} B")
        if self.exefs_bytes:
            parts.append(f"ExeFS {self.exefs_bytes} B")
        if self.romfs_bytes:
            parts.append(f"RomFS {self.romfs_bytes} B")
        detail = ", ".join(parts) if parts else "no encrypted regions"
        method = "" if self.crypto_method is None else f", crypto 0x{self.crypto_method:02X}"
        return f"{self.action} ({detail}{method})"


def parse_exefs_table(header: bytes) -> list[ExefsEntry]:
    """Read the decrypted ExeFS filename table."""
    if len(header) < EXEFS_HEADER_SIZE:
        raise ImageError("ExeFS filename table is truncated")
    entries: list[ExefsEntry] = []
    for index in range(EXEFS_ENTRIES):
        start = index * EXEFS_ENTRY_SIZE
        name = header[start : start + 8].rstrip(b"\x00").decode("ascii", "replace")
        if not name:
            continue
        entries.append(
            ExefsEntry(
                name=name,
                offset=int.from_bytes(header[start + 8 : start + 12], "little"),
                size=int.from_bytes(header[start + 12 : start + 16], "little"),
            )
        )
    return entries


def _uses_fixed_system_key(program_id: int) -> bool:
    return bool(program_id & (0x10 << 32))


def resolve_keys(
    header: NcchHeader,
    keys: KeyMaterial,
    seeddb: SeedDb | None,
    *,
    crypto_method: int,
    fixed_key: bool,
) -> tuple[bytes, bytes]:
    """Return ``(menu_info_key, content_key)`` for this NCCH."""
    key_y = header.key_y
    if header.flags.uses_seed:
        if seeddb is None:
            raise SeedError(
                f"title {header.program_id:016X} uses seed crypto, so a seeddb.bin is required.\n"
                "Pass --seeddb PATH (ctrtool's seeddb.bin) and try again."
            )
        try:
            seed = seeddb.seed_for(header.seed_verify, header.program_id)
        except KeyError as exc:
            raise SeedError(
                f"no seed for title {header.program_id:016X} in the supplied seeddb.bin "
                f"(seed verify {header.seed_verify.hex()}).\n"
                "Update seeddb.bin and try again."
            ) from exc
        key_y = sha256(key_y + seed).digest()[:16]

    if fixed_key:
        if _uses_fixed_system_key(header.program_id):
            normal = keys.require_named(
                "fixedSystemKey", f"title {header.program_id:016X} uses the fixed system key"
            )
        else:
            normal = bytes(16)
        return normal, normal

    menu_key = scramble(keys.require_x(MAIN_KEY_SLOT, "ExHeader/ExeFS"), key_y)
    slot = SLOT_FOR_CRYPTO_METHOD.get(crypto_method)
    if slot is None:
        raise MissingKeyError(
            f"unknown crypto method 0x{crypto_method:02X}; expected one of "
            + ", ".join(f"0x{value:02X}" for value in SLOT_FOR_CRYPTO_METHOD)
        )
    if slot == MAIN_KEY_SLOT:
        return menu_key, menu_key
    content_key = scramble(keys.require_x(slot, f"crypto method 0x{crypto_method:02X}"), key_y)
    return menu_key, content_key


def _xor_region(fp, offset: int, size: int, key: bytes, title_id: int, counter: int, report) -> None:
    """Stream ``size`` bytes at ``offset`` through AES-CTR in place."""
    stream = ctr_stream(key, title_id, counter)
    done = 0
    fp.seek(offset)
    while done < size:
        chunk = fp.read(min(CHUNK, size - done))
        if not chunk:
            raise ImageError(f"unexpected end of file inside a region at 0x{offset:X}")
        fp.seek(offset + done)
        fp.write(stream.encrypt(chunk))
        done += len(chunk)
        report(done)


def process_ncch(
    fp,
    base: int,
    keys: KeyMaterial,
    *,
    mode: str,
    index: int | None = None,
    seeddb: SeedDb | None = None,
    target_method: int | None = None,
    fixed_key: bool | None = None,
    progress=None,
) -> NcchReport:
    """Decrypt or encrypt one NCCH in place, starting at ``base``."""
    if mode not in ("decrypt", "encrypt"):
        raise ValueError("mode must be 'decrypt' or 'encrypt'")

    fp.seek(base)
    header = NcchHeader.parse(fp.read(0x200))
    label = "NCCH" if index is None else f"partition {index}"

    if mode == "decrypt" and header.flags.no_crypto:
        return NcchReport(header.partition_id, index, "skipped", "already decrypted")
    if mode == "encrypt" and not header.flags.no_crypto:
        return NcchReport(
            header.partition_id, index, "skipped", "already encrypted", header.flags.crypto_method
        )

    method = target_method if (mode == "encrypt" and target_method is not None) else header.flags.crypto_method
    wants_fixed = header.flags.fixed_key if fixed_key is None else fixed_key
    menu_key, content_key = resolve_keys(
        header, keys, seeddb, crypto_method=method, fixed_key=wants_fixed
    )

    title_id = header.title_id
    report = NcchReport(
        partition_id=header.partition_id,
        index=index,
        action="decrypted" if mode == "decrypt" else "encrypted",
        crypto_method=method,
    )

    # 1. ExHeader — menu-info key, counter 1.
    if header.exheader_size:
        size = _bounded(header.exheader_size, label, "ExHeader")
        _xor_region(
            fp, base + 0x200, size, menu_key, title_id, COUNTER_EXHEADER,
            _region_progress(progress, f"{label}: ExHeader", size),
        )
        report.exheader_bytes = size

    # 2. ExeFS — the table itself uses the menu-info key, then each file is
    #    decrypted with the key the 3DS uses for it.
    if header.exefs_size:
        table_offset = base + header.exefs_offset
        table_size = min(EXEFS_HEADER_SIZE, header.exefs_size)
        table_progress = _region_progress(progress, f"{label}: ExeFS table", table_size)
        if mode == "decrypt":
            # The table is encrypted, so decrypt it before reading the entries.
            _xor_region(fp, table_offset, table_size, menu_key, title_id, COUNTER_EXEFS, table_progress)
            fp.seek(table_offset)
            table = fp.read(EXEFS_HEADER_SIZE)
        else:
            # Encrypting: read the entries while the table is still plaintext.
            fp.seek(table_offset)
            table = fp.read(EXEFS_HEADER_SIZE)
            _xor_region(fp, table_offset, table_size, menu_key, title_id, COUNTER_EXEFS, table_progress)
        entries = parse_exefs_table(table)
        for entry in entries:
            key = menu_key if entry.name in EXEFS_MENU_FILES else content_key
            offset = base + header.exefs_offset + EXEFS_HEADER_SIZE + entry.offset
            counter = COUNTER_EXEFS + (EXEFS_HEADER_SIZE + entry.offset) // 0x10
            size = _bounded(entry.size, label, f"ExeFS {entry.name}")
            if offset + size > base + header.exefs_offset + header.exefs_size:
                raise ImageError(
                    f"{label}: ExeFS entry {entry.name!r} runs past the end of the ExeFS region"
                )
            _xor_region(
                fp, offset, size, key, title_id, counter,
                _region_progress(progress, f"{label}: ExeFS {entry.name}", size),
            )
            report.exefs_bytes += size

    # 3. RomFS — content key, counter 3.
    if header.romfs_size and not header.flags.no_romfs:
        _xor_region(
            fp, base + header.romfs_offset, header.romfs_size, content_key, title_id, COUNTER_ROMFS,
            _region_progress(progress, f"{label}: RomFS", header.romfs_size),
        )
        report.romfs_bytes = header.romfs_size

    # 4. Record the new state. Only the NoCrypto bit changes: keeping the crypto
    #    method, fixed-key and seed bits is what makes a later `encrypt` restore
    #    the original image exactly, and 3dbrew is explicit that NoCrypto takes
    #    precedence over the other encryption flags.
    if mode == "decrypt":
        new_flags = header.flags.encode(header.raw_flags, no_crypto=True)
    else:
        changes: dict[str, object] = {"no_crypto": False}
        if target_method is not None:
            changes["crypto_method"] = target_method
        if fixed_key is not None:
            changes["fixed_key"] = fixed_key
        new_flags = header.flags.encode(header.raw_flags, **changes)
    fp.seek(base + 0x188)
    fp.write(new_flags)
    return report


def _bounded(size: int, label: str, what: str) -> int:
    if size < 0 or size > 0x10000000:
        raise ImageError(f"{label}: implausible {what} size 0x{size:X}")
    return size


def _region_progress(progress, label: str, total: int):
    if progress is None:
        return lambda done: None
    return progress.region(label, total)


# -- reading and writing whole partitions ------------------------------------


@dataclass
class NcchRegions:
    """The three encrypted regions of one NCCH, as plain bytes."""

    header: NcchHeader
    exheader: bytes
    exefs_files: dict[str, bytes]
    romfs: bytes | None

    @property
    def title_id(self) -> int:
        return self.header.program_id


def read_regions(fp, base: int = 0) -> NcchRegions:
    """Read a decrypted NCCH's ExHeader, ExeFS files and RomFS."""
    from . import exefs

    fp.seek(base)
    header = NcchHeader.parse(fp.read(0x200))
    exheader = b""
    if header.exheader_size:
        fp.seek(base + 0x200)
        exheader = fp.read(header.exheader_size)
    files: dict[str, bytes] = {}
    if header.exefs_size:
        files = exefs.read(fp, base, header.exefs_offset, header.exefs_size)
    romfs = None
    if header.romfs_size and not header.flags.no_romfs:
        fp.seek(base + header.romfs_offset)
        romfs = fp.read(header.romfs_size)
    return NcchRegions(header, exheader, files, romfs)


def build_ncch(
    header_raw: bytes,
    *,
    exheader: bytes,
    exefs_files: dict[str, bytes],
    romfs: bytes | None,
    exefs_offset: int | None = None,
) -> bytes:
    """Assemble a decrypted NCCH from its parts, rewriting the sizes it implies.

    The output keeps the original flags except NoCrypto, which is set: a rebuilt
    image is plaintext by definition, and that is what ``extract``/``rebuild``
    hand back to translators.
    """
    from . import exefs

    if len(header_raw) < 0x200:
        raise ImageError("NCCH header is truncated")
    header = NcchHeader.parse(header_raw)

    exefs_region = exefs.build(exefs_files) if exefs_files else b""
    minimum = _align(0x200 + len(exheader), MEDIA_UNIT)
    chosen = exefs_offset or header.exefs_offset or minimum
    if chosen < minimum:
        chosen = minimum
    chosen = _align(chosen, MEDIA_UNIT)

    romfs_region = romfs or b""
    romfs_at = _align(chosen + len(exefs_region), MEDIA_UNIT) if romfs_region else 0
    total = _align((romfs_at + len(romfs_region)) if romfs_region else (chosen + len(exefs_region)), MEDIA_UNIT)

    image = bytearray(total)
    image[0:0x200] = header_raw[:0x200]
    image[0x200 : 0x200 + len(exheader)] = exheader
    if exefs_region:
        image[chosen : chosen + len(exefs_region)] = exefs_region
    if romfs_region:
        image[romfs_at : romfs_at + len(romfs_region)] = romfs_region

    def put(offset: int, value: int, width: int = 4) -> None:
        image[offset : offset + width] = value.to_bytes(width, "little")

    put(0x104, total // MEDIA_UNIT)
    put(0x1A0, chosen // MEDIA_UNIT)
    put(0x1A4, len(exefs_region) // MEDIA_UNIT)
    put(0x1B0, romfs_at // MEDIA_UNIT)
    put(0x1B4, len(romfs_region) // MEDIA_UNIT)

    flags = header.flags.encode(header.raw_flags, no_crypto=True)
    if romfs_region:
        flags = header.flags.encode(flags, no_romfs=False)
    elif header.flags.no_romfs:
        flags = header.flags.encode(flags, no_romfs=True)
    image[0x188:0x190] = flags
    return bytes(image)


def _align(value: int, unit: int) -> int:
    return -(-value // unit) * unit
