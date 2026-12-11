"""ExeFS: the small, fixed-name file table inside an NCCH.

A decrypted ExeFS is a 0x200-byte filename table followed by the files it
names — ``.code`` (the executable), ``icon`` (an SMDH blob), ``banner``,
``logo`` and up to six more. Every entry's offset is relative to the end of the
table. d3DSe can take the region apart and put it back together, which is what
translation and modding workflows need.
"""

from __future__ import annotations

from pathlib import Path

from .errors import ImageError
from .ncch import EXEFS_ENTRY_SIZE, EXEFS_HEADER_SIZE, ExefsEntry, parse_exefs_table

TABLE_SIZE = EXEFS_HEADER_SIZE
MAX_FILES = 10


def read(fp, base: int, offset: int, size: int) -> dict[str, bytes]:
    """Return the decrypted files of one ExeFS region."""
    if size < TABLE_SIZE:
        raise ImageError("ExeFS region is smaller than its 0x200-byte table")
    fp.seek(base + offset)
    table = fp.read(TABLE_SIZE)
    entries = parse_exefs_table(table)
    files: dict[str, bytes] = {}
    for entry in entries:
        if TABLE_SIZE + entry.offset + entry.size > size:
            raise ImageError(
                f"ExeFS entry {entry.name!r} runs past the end of the region "
                f"(offset 0x{entry.offset:X}, size 0x{entry.size:X}, region 0x{size:X})"
            )
        fp.seek(base + offset + TABLE_SIZE + entry.offset)
        files[entry.name] = fp.read(entry.size)
    return files


def build_table(files: dict[str, bytes]) -> bytes:
    """Serialise the filename table for ``files``, in the order given."""
    if len(files) > MAX_FILES:
        raise ImageError(f"ExeFS holds at most {MAX_FILES} files, got {len(files)}")
    table = bytearray(TABLE_SIZE)
    offset = 0
    for index, (name, payload) in enumerate(files.items()):
        try:
            encoded = name.encode("ascii", "strict")
        except UnicodeEncodeError:
            raise ImageError(f"ExeFS name {name!r} must be ASCII") from None
        if not encoded or len(encoded) > 8:
            raise ImageError(f"ExeFS name {name!r} must be 1 to 8 ASCII characters")
        entry = index * EXEFS_ENTRY_SIZE
        table[entry : entry + 8] = encoded.ljust(8, b"\x00")
        table[entry + 8 : entry + 12] = offset.to_bytes(4, "little")
        table[entry + 12 : entry + 16] = len(payload).to_bytes(4, "little")
        offset += len(payload)
    return bytes(table)


def build(files: dict[str, bytes]) -> bytes:
    """Serialise a whole ExeFS region: table, then the files, padded to 0x200."""
    payload = build_table(files) + b"".join(files.values())
    return payload + bytes(-len(payload) % TABLE_SIZE)


def extract(fp, base: int, offset: int, size: int, outdir: Path) -> list[Path]:
    """Write every ExeFS file under ``outdir`` and return the paths written."""
    files = read(fp, base, offset, size)
    outdir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, payload in files.items():
        target = outdir / name
        target.write_bytes(payload)
        written.append(target)
    return written


def load_directory(path: Path) -> dict[str, bytes]:
    """Read a directory of ExeFS files, keeping the order the user arranged."""
    if not path.is_dir():
        raise ImageError(f"{path} is not a directory")
    files: dict[str, bytes] = {}
    for entry in sorted(path.iterdir(), key=lambda item: item.name):
        if entry.is_file():
            files[entry.name] = entry.read_bytes()
    if not files:
        raise ImageError(f"{path} holds no files to pack into an ExeFS")
    return files


def entries(files: dict[str, bytes]) -> list[ExefsEntry]:
    """The table entries ``build`` would write, for reporting."""
    table = build_table(files)
    return parse_exefs_table(table)
