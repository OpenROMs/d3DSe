"""RomFS: the read-only file tree inside an NCCH, wrapped in an IVFC hash tree.

Layout (3dbrew, RomFS), with every offset relative to the start of the region:

===========  ==========================================================
0x0000       IVFC header, 0x5C bytes
0x0060       master hash: SHA-256 per 0x1000-byte block of the level 1 table
0x1000       level 3: metadata header (0x28), hash tables, metadata, data
then         level 1 table: SHA-256 per 0x1000-byte block of the level 2 table
then         level 2 table: SHA-256 per 0x1000-byte block of level 3
===========  ==========================================================

The metadata is a pair of node tables: directories point at their first child
directory and first file, every node points at its next sibling, and both tables
carry a chained hash table keyed by ``(parent offset, name)`` for O(1) lookup.

d3DSe reads the tree (for ``extract``) and writes a fresh, hash-correct one (for
``rebuild``). The writer follows the layout 3dstool produces, which is what the
3DS and every emulator accept.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ImageError

IVFC_MAGIC = b"IVFC"
IVFC_VERSION = 0x10000
BLOCK = 0x1000
HASH_SIZE = 0x20
IVFC_HEADER_SIZE = 0x5C
META_HEADER_SIZE = 0x28
DIR_ENTRY_SIZE = 0x18
FILE_ENTRY_SIZE = 0x20
NAME_ALIGN = 4
DATA_ALIGN = 0x10
UNUSED = 0xFFFFFFFF


@dataclass(frozen=True)
class IvfcLevel:
    offset: int
    size: int
    block_log2: int


@dataclass(frozen=True)
class IvfcHeader:
    master_hash_size: int
    levels: list[IvfcLevel]

    @classmethod
    def parse(cls, data: bytes) -> "IvfcHeader":
        if len(data) < IVFC_HEADER_SIZE:
            raise ImageError("IVFC header is truncated (needs 0x5C bytes)")
        if data[0:4] != IVFC_MAGIC:
            raise ImageError("IVFC magic not found: this NCCH has no RomFS, or it is still encrypted")
        version = int.from_bytes(data[4:8], "little")
        if version != IVFC_VERSION:
            raise ImageError(f"unsupported IVFC version 0x{version:X}")
        levels = []
        for index in range(3):
            start = 0x0C + index * 0x18
            levels.append(
                IvfcLevel(
                    offset=int.from_bytes(data[start : start + 8], "little"),
                    size=int.from_bytes(data[start + 8 : start + 0x10], "little"),
                    block_log2=int.from_bytes(data[start + 0x10 : start + 0x14], "little"),
                )
            )
        return cls(master_hash_size=int.from_bytes(data[8:0x0C], "little"), levels=levels)

    def level3_offset(self) -> int:
        """Where level 3 physically starts: after the header and the master hash."""
        header_end = -(-IVFC_HEADER_SIZE // HASH_SIZE) * HASH_SIZE
        return -(-(header_end + self.master_hash_size) // BLOCK) * BLOCK


@dataclass(frozen=True)
class MetaHeader:
    dir_hash_offset: int
    dir_hash_size: int
    dir_meta_offset: int
    dir_meta_size: int
    file_hash_offset: int
    file_hash_size: int
    file_meta_offset: int
    file_meta_size: int
    data_offset: int

    @classmethod
    def parse(cls, data: bytes) -> "MetaHeader":
        if len(data) < META_HEADER_SIZE:
            raise ImageError("RomFS metadata header is truncated")
        values = struct.unpack("<10I", data[:META_HEADER_SIZE])
        if values[0] != META_HEADER_SIZE:
            raise ImageError(f"unexpected RomFS header length {values[0]}")
        return cls(*values[1:])


@dataclass
class Node:
    name: str
    is_dir: bool
    parent: int
    sibling: int
    child: int = UNUSED
    first_file: int = UNUSED
    next_hash: int = UNUSED
    data_offset: int = 0
    data_size: int = 0
    offset: int = 0
    children: list["Node"] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "type": "directory" if self.is_dir else "file",
            "size": self.data_size,
        }


@dataclass
class RomFs:
    header: IvfcHeader
    meta: MetaHeader
    root: Node
    raw_level3: bytes

    @classmethod
    def parse(cls, region: bytes) -> "RomFs":
        header = IvfcHeader.parse(region)
        level3_offset = header.level3_offset()
        level3_size = header.levels[2].size
        if level3_offset + level3_size > len(region):
            raise ImageError(
                "RomFS level 3 runs past the end of the region "
                f"(0x{level3_offset + level3_size:X} > 0x{len(region):X})"
            )
        level3 = region[level3_offset : level3_offset + level3_size]
        meta = MetaHeader.parse(level3)
        root = _read_directory(level3, meta, 0)
        _attach_children(level3, meta, root)
        return cls(header, meta, root, level3)

    def walk(self) -> list[tuple[str, Node]]:
        """Every node as ``(path, node)``, directories first, depth first."""
        found: list[tuple[str, Node]] = []

        def visit(node: Node, prefix: str) -> None:
            for child in node.children:
                path = f"{prefix}/{child.name}" if prefix else child.name
                found.append((path, child))
                if child.is_dir:
                    visit(child, path)

        visit(self.root, "")
        return found

    def files(self) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        for path, node in self.walk():
            if node.is_dir:
                continue
            start = self.meta.data_offset + node.data_offset
            out[path] = self.raw_level3[start : start + node.data_size]
        return out

    def total_size(self) -> int:
        return sum(node.data_size for _, node in self.walk() if not node.is_dir)

    def file_count(self) -> int:
        return sum(1 for _, node in self.walk() if not node.is_dir)

    def dir_count(self) -> int:
        return sum(1 for _, node in self.walk() if node.is_dir)


def _read_directory(level3: bytes, meta: MetaHeader, offset: int) -> Node:
    start = meta.dir_meta_offset + offset
    if start + DIR_ENTRY_SIZE > len(level3):
        raise ImageError(f"RomFS directory entry at 0x{offset:X} is outside the metadata table")
    parent, sibling, child, first_file, next_hash, name_size = struct.unpack(
        "<6I", level3[start : start + DIR_ENTRY_SIZE]
    )
    name = _read_name(level3, start + DIR_ENTRY_SIZE, name_size)
    return Node(
        name=name,
        is_dir=True,
        parent=parent,
        sibling=sibling,
        child=child,
        first_file=first_file,
        next_hash=next_hash,
        offset=offset,
    )


def _read_file(level3: bytes, meta: MetaHeader, offset: int) -> Node:
    start = meta.file_meta_offset + offset
    if start + FILE_ENTRY_SIZE > len(level3):
        raise ImageError(f"RomFS file entry at 0x{offset:X} is outside the metadata table")
    parent, sibling = struct.unpack("<2I", level3[start : start + 8])
    data_offset, data_size = struct.unpack("<2Q", level3[start + 8 : start + 0x18])
    next_hash, name_size = struct.unpack("<2I", level3[start + 0x18 : start + 0x20])
    name = _read_name(level3, start + FILE_ENTRY_SIZE, name_size)
    return Node(
        name=name,
        is_dir=False,
        parent=parent,
        sibling=sibling,
        next_hash=next_hash,
        data_offset=data_offset,
        data_size=data_size,
        offset=offset,
    )


def _read_name(level3: bytes, start: int, size: int) -> str:
    return level3[start : start + size].decode("utf-16-le", "replace")


def _attach_children(level3: bytes, meta: MetaHeader, node: Node) -> None:
    cursor = node.first_file
    while cursor != UNUSED:
        entry = _read_file(level3, meta, cursor)
        node.children.append(entry)
        cursor = entry.sibling
    cursor = node.child
    while cursor != UNUSED:
        entry = _read_directory(level3, meta, cursor)
        node.children.append(entry)
        _attach_children(level3, meta, entry)
        cursor = entry.sibling


# -- writing -----------------------------------------------------------------

DIR_PLAN = 0
FILE_PLAN = 1


def _hash_table_length(count: int) -> int:
    """Bucket count for ``count`` entries, as the 3DS itself computes it."""
    if count < 3:
        return 3
    if count < 19:
        return count | 1
    while any(count % prime == 0 for prime in (2, 3, 5, 7, 11, 13, 17)):
        count += 1
    return count


def _path_hash(name: str, parent_offset: int) -> int:
    raw = name.encode("utf-16-le")
    value = (parent_offset ^ 123456789) & 0xFFFFFFFF
    for index in range(0, len(raw), 2):
        value = ((value >> 5) | (value << 27)) & 0xFFFFFFFF
        value ^= raw[index] | (raw[index + 1] << 8)
    return value & 0xFFFFFFFF


def _name_bytes(name: str) -> bytes:
    raw = name.encode("utf-16-le")
    return raw + bytes(-len(raw) % NAME_ALIGN)


class _Entry:
    """One node on its way into a table: directory or file."""

    def __init__(self, name: str, parent: int, *, is_dir: bool, data: bytes = b"") -> None:
        self.name = name
        self.parent = parent
        self.is_dir = is_dir
        self.data = data
        self.offset = 0
        self.sibling = UNUSED
        self.child = UNUSED
        self.first_file = UNUSED
        self.next_hash = UNUSED
        self.data_offset = 0

    @property
    def size(self) -> int:
        base = DIR_ENTRY_SIZE if self.is_dir else FILE_ENTRY_SIZE
        return base + len(_name_bytes(self.name))

    def link(self, table: list["_Entry"]) -> None:
        """Point siblings, children and hash chains at their final offsets."""
        groups: dict[int, list[_Entry]] = {}
        for entry in table:
            groups.setdefault(entry.parent, []).append(entry)
        for group in groups.values():
            for position, entry in enumerate(group):
                if position + 1 < len(group):
                    entry.sibling = group[position + 1].offset

        buckets: dict[int, int] = {}
        count = _hash_table_length(len(table))
        for entry in table:
            slot = _path_hash(entry.name, entry.parent if entry.parent != UNUSED else 0) % count
            entry.next_hash = buckets.get(slot, UNUSED)
            buckets[slot] = entry.offset

    def hash_buckets(self, table: list["_Entry"]) -> list[int]:
        count = _hash_table_length(len(table))
        buckets = [UNUSED] * count
        for entry in table:
            slot = _path_hash(entry.name, entry.parent if entry.parent != UNUSED else 0) % count
            buckets[slot] = entry.offset
        return buckets


def build(tree: dict[str, bytes]) -> bytes:
    """Build a RomFS region from ``{relative/path: bytes}``."""
    contents: dict[tuple[str, ...], dict[str, bytes]] = {(): {}}
    children: dict[tuple[str, ...], set[tuple[str, ...]]] = {(): set()}
    for path, payload in sorted(tree.items()):
        parts = [part for part in path.replace("\\", "/").split("/") if part not in ("", ".")]
        if not parts:
            raise ImageError("a RomFS file needs a name")
        if any(part == ".." for part in parts):
            raise ImageError(f"refusing to add {path!r}: '..' is not a RomFS path component")
        for depth in range(1, len(parts)):
            key = tuple(parts[:depth])
            if key not in contents:
                contents[key] = {}
                children[key] = set()
                children[tuple(parts[: depth - 1])].add(key)
        directory = tuple(parts[:-1])
        if parts[-1] in contents[directory]:
            raise ImageError(f"duplicate RomFS file {path!r}")
        contents[directory][parts[-1]] = payload

    # Directories breadth first: root, then every child of root, then theirs.
    order: list[tuple[str, ...]] = [()]
    for key in order:
        order.extend(sorted(children[key]))

    dirs: list[_Entry] = []
    dir_index: dict[tuple[str, ...], int] = {}
    files: list[_Entry] = []
    for key in order:
        index = len(dirs)
        dir_index[key] = index
        parent = dir_index[tuple(key[:-1])] if key else UNUSED
        dirs.append(_Entry(key[-1] if key else "", parent, is_dir=True))
        for name in sorted(contents[key]):
            files.append(_Entry(name, index, is_dir=False, data=contents[key][name]))

    for entry in dirs:
        entry.link(dirs)
    for entry in files:
        entry.link(files)

    # Children and first files are positional, so they are wired after the sort.
    for index, entry in enumerate(dirs):
        kids = [item for item in dirs[1:] if item.parent == index]
        entry.child = kids[0].offset if kids else UNUSED
        own = [item for item in files if item.parent == index]
        entry.first_file = own[0].offset if own else UNUSED

    cursor = 0
    for entry in dirs:
        entry.offset = cursor
        cursor += entry.size
    dir_meta_size = cursor

    cursor = 0
    for entry in files:
        entry.offset = cursor
        cursor += entry.size
    file_meta_size = cursor

    # Offsets are final now, so the links can be recomputed against them.
    for entry in dirs:
        entry.link(dirs)
    for entry in files:
        entry.link(files)
    for index, entry in enumerate(dirs):
        kids = [item for item in dirs[1:] if item.parent == index]
        entry.child = kids[0].offset if kids else UNUSED
        own = [item for item in files if item.parent == index]
        entry.first_file = own[0].offset if own else UNUSED

    dir_buckets = dirs[0].hash_buckets(dirs)
    file_buckets = dirs[0].hash_buckets(files)

    dir_hash_offset = META_HEADER_SIZE
    dir_meta_offset = dir_hash_offset + len(dir_buckets) * 4
    file_hash_offset = dir_meta_offset + dir_meta_size
    file_meta_offset = file_hash_offset + len(file_buckets) * 4
    data_offset = _align(file_meta_offset + file_meta_size, DATA_ALIGN)

    body = bytearray(data_offset)
    struct.pack_into(
        "<10I",
        body,
        0,
        META_HEADER_SIZE,
        dir_hash_offset,
        len(dir_buckets) * 4,
        dir_meta_offset,
        dir_meta_size,
        file_hash_offset,
        len(file_buckets) * 4,
        file_meta_offset,
        file_meta_size,
        data_offset,
    )
    for position, head in enumerate(dir_buckets):
        struct.pack_into("<I", body, dir_hash_offset + position * 4, head)
    for position, head in enumerate(file_buckets):
        struct.pack_into("<I", body, file_hash_offset + position * 4, head)

    for index, entry in enumerate(dirs):
        start = dir_meta_offset + entry.offset
        name = _name_bytes(entry.name)
        struct.pack_into(
            "<6I",
            body,
            start,
            entry.parent if index else 0,
            entry.sibling,
            entry.child,
            entry.first_file,
            entry.next_hash,
            len(entry.name.encode("utf-16-le")),
        )
        body[start + DIR_ENTRY_SIZE : start + DIR_ENTRY_SIZE + len(name)] = name

    data_cursor = 0
    for entry in files:
        entry.data_offset = data_cursor
        data_cursor = _align(data_cursor + len(entry.data), DATA_ALIGN)
    payload = bytearray(data_cursor)
    for entry in files:
        start = file_meta_offset + entry.offset
        name = _name_bytes(entry.name)
        struct.pack_into(
            "<2I2Q2I",
            body,
            start,
            entry.parent,
            entry.sibling,
            entry.data_offset,
            len(entry.data),
            entry.next_hash,
            len(entry.name.encode("utf-16-le")),
        )
        body[start + FILE_ENTRY_SIZE : start + FILE_ENTRY_SIZE + len(name)] = name
        payload[entry.data_offset : entry.data_offset + len(entry.data)] = entry.data

    level3 = bytes(body) + bytes(payload)
    level3 += bytes(-len(level3) % BLOCK)
    return _wrap(level3)


def _wrap(level3: bytes) -> bytes:
    level2_size = _align(len(level3), BLOCK) // BLOCK * HASH_SIZE
    level1_size = _align(level2_size, BLOCK) // BLOCK * HASH_SIZE
    master_size = _align(level1_size, BLOCK) // BLOCK * HASH_SIZE
    level2_offset = _align(level1_size, BLOCK)
    level3_logical = _align(level2_offset + level2_size, BLOCK)
    level3_file_offset = _align(_align(IVFC_HEADER_SIZE, HASH_SIZE) + master_size, BLOCK)

    header = bytearray(IVFC_HEADER_SIZE)
    header[0:4] = IVFC_MAGIC
    struct.pack_into("<I", header, 4, IVFC_VERSION)
    struct.pack_into("<I", header, 8, master_size)
    struct.pack_into("<QQI", header, 0x0C, 0, level1_size, 12)
    struct.pack_into("<QQI", header, 0x24, level2_offset, level2_size, 12)
    struct.pack_into("<QQI", header, 0x3C, level3_logical, len(level3), 12)

    level2 = _hash_blocks(level3)
    level1 = _hash_blocks(level2)
    master = _hash_blocks(level1)

    total = (
        level3_file_offset
        + len(level3)
        + _align(level1_size, BLOCK)
        + _align(level2_size, BLOCK)
    )
    out = bytearray(total)
    out[0:IVFC_HEADER_SIZE] = header
    out[_align(IVFC_HEADER_SIZE, HASH_SIZE) : _align(IVFC_HEADER_SIZE, HASH_SIZE) + len(master)] = master
    out[level3_file_offset : level3_file_offset + len(level3)] = level3
    level1_at = level3_file_offset + len(level3)
    out[level1_at : level1_at + len(level1)] = level1
    level2_at = level1_at + _align(level1_size, BLOCK)
    out[level2_at : level2_at + len(level2)] = level2
    return bytes(out)


def _hash_blocks(data: bytes) -> bytes:
    from hashlib import sha256

    out = bytearray()
    for start in range(0, len(data), BLOCK):
        out += sha256(data[start : start + BLOCK].ljust(BLOCK, b"\x00")).digest()
    return bytes(out)


def _align(value: int, unit: int) -> int:
    return -(-value // unit) * unit


def load_directory(path: Path) -> dict[str, bytes]:
    """Read a directory tree into ``{relative/path: bytes}`` for :func:`build`."""
    if not path.is_dir():
        raise ImageError(f"{path} is not a directory")
    tree: dict[str, bytes] = {}
    for entry in sorted(path.rglob("*")):
        if entry.is_file():
            tree[entry.relative_to(path).as_posix()] = entry.read_bytes()
    if not tree:
        raise ImageError(f"{path} holds no files to pack into a RomFS")
    return tree


def extract(romfs: RomFs, outdir: Path) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for relative, payload in romfs.files().items():
        target = outdir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        written.append(target)
    return written


def verify_hashes(region: bytes) -> list[str]:
    """Check the IVFC hash chain, returning a list of problems (empty is good)."""
    try:
        header = IvfcHeader.parse(region)
    except ImageError as exc:
        return [str(exc)]
    level3_offset = header.level3_offset()
    level3_size = header.levels[2].size
    level1_size = header.levels[0].size
    level2_size = header.levels[1].size
    level3 = region[level3_offset : level3_offset + level3_size]
    level1_at = level3_offset + level3_size
    level2_at = level1_at + _align(level1_size, BLOCK)
    if level2_at + level2_size > len(region):
        return ["the IVFC hash tables run past the end of the RomFS region"]
    level1 = region[level1_at : level1_at + level1_size]
    level2 = region[level2_at : level2_at + level2_size]
    master_at = _align(IVFC_HEADER_SIZE, HASH_SIZE)
    master = region[master_at : master_at + header.master_hash_size]

    problems: list[str] = []
    if _hash_blocks(level3) != level2:
        problems.append("the level 2 hash table does not match level 3")
    if _hash_blocks(level2) != level1:
        problems.append("the level 1 hash table does not match level 2")
    if _hash_blocks(level1) != master:
        problems.append("the master hash does not match level 1")
    return problems
