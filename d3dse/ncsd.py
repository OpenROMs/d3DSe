"""NCSD containers: ``.3ds`` / ``.cci`` images holding up to eight NCCH partitions."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import ImageError
from .ncch import MEDIA_UNIT, NcchReport, process_ncch
from .progress import Progress

PARTITION_COUNT = 8
TABLE_OFFSET = 0x120
IDS_OFFSET = 0x190


@dataclass(frozen=True)
class NcsdPartition:
    index: int
    offset: int
    size: int
    partition_id: int


@dataclass(frozen=True)
class NcsdHeader:
    media_size: int
    media_id: int
    partitions: list[NcsdPartition]

    @classmethod
    def parse(cls, data: bytes) -> "NcsdHeader":
        if len(data) < 0x200:
            raise ImageError("NCSD header is truncated (needs 0x200 bytes)")
        if data[0x100:0x104] != b"NCSD":
            raise ImageError("NCSD magic not found at 0x100")
        partitions: list[NcsdPartition] = []
        for index in range(PARTITION_COUNT):
            entry = TABLE_OFFSET + index * 8
            offset = int.from_bytes(data[entry : entry + 4], "little") * MEDIA_UNIT
            size = int.from_bytes(data[entry + 4 : entry + 8], "little") * MEDIA_UNIT
            if not offset or not size:
                continue
            id_start = IDS_OFFSET + index * 8
            partition_id = int.from_bytes(data[id_start : id_start + 8], "little")
            partitions.append(NcsdPartition(index, offset, size, partition_id))
        return cls(
            media_size=int.from_bytes(data[0x104:0x108], "little") * MEDIA_UNIT,
            media_id=int.from_bytes(data[0x108:0x110], "little"),
            partitions=partitions,
        )


def process_ncsd(
    fp,
    keys,
    *,
    mode: str,
    seeddb=None,
    target_method: int | None = None,
    fixed_key: bool | None = None,
    progress: Progress | None = None,
) -> list[NcchReport]:
    """Decrypt or encrypt every NCCH partition of an NCSD image in place."""
    fp.seek(0)
    header = NcsdHeader.parse(fp.read(0x400))
    fp.seek(0, 2)
    file_size = fp.tell()
    if progress:
        progress.line(
            f"NCSD: {len(header.partitions)} partition(s), media id {header.media_id:016X}"
        )

    reports: list[NcchReport] = []
    for partition in header.partitions:
        if partition.offset + MEDIA_UNIT > file_size:
            reports.append(
                NcchReport(
                    partition.partition_id, partition.index, "skipped",
                    f"partition starts past the end of the file (0x{partition.offset:X})",
                )
            )
            continue
        # Each NCCH keeps its own crypto method byte, so re-encryption restores
        # what the partition was built with unless the user overrides it.
        reports.append(
            process_ncch(
                fp,
                partition.offset,
                keys,
                mode=mode,
                index=partition.index,
                seeddb=seeddb,
                target_method=target_method,
                fixed_key=fixed_key,
                progress=progress,
            )
        )
    return reports


# -- building, trimming and padding ------------------------------------------

#: Title-id high word of an update partition; retail carts often carry a dummy.
UPDATE_CATEGORY = 0x0004000E
FIRST_PARTITION = 0x4000


def partition_title_id(data: bytes) -> int | None:
    """The program id of the NCCH inside ``data``, or ``None`` if it is not one."""
    if len(data) < 0x120 or data[0x100:0x104] != b"NCCH":
        return None
    return int.from_bytes(data[0x118:0x120], "little")


def is_update_partition(data: bytes) -> bool:
    title_id = partition_title_id(data)
    return title_id is not None and (title_id >> 32) == UPDATE_CATEGORY


def build_header(partitions: list[tuple[int, int, int]], *, media_id: int, total: int) -> bytes:
    """Assemble the two 0x200-byte NCSD headers for ``(id, offset, size)`` rows."""
    header = bytearray(0x200)
    header[0x100:0x104] = b"NCSD"
    header[0x104:0x108] = (total // MEDIA_UNIT).to_bytes(4, "little")
    header[0x108:0x110] = media_id.to_bytes(8, "little")
    for index, (partition_id, offset, size) in enumerate(partitions):
        entry = TABLE_OFFSET + index * 8
        header[entry : entry + 4] = (offset // MEDIA_UNIT).to_bytes(4, "little")
        header[entry + 4 : entry + 8] = (size // MEDIA_UNIT).to_bytes(4, "little")
        ids = IDS_OFFSET + index * 8
        header[ids : ids + 8] = partition_id.to_bytes(8, "little")
    return bytes(header)


def layout(sizes: list[int]) -> list[tuple[int, int]]:
    """``(offset, size)`` per partition, starting at 0x4000 and 0x200-aligned."""
    cursor = FIRST_PARTITION
    rows: list[tuple[int, int]] = []
    for size in sizes:
        rows.append((cursor, size))
        cursor += -(-size // MEDIA_UNIT) * MEDIA_UNIT
    return rows


def write_container(dst, parts: list[tuple[int, bytes]]) -> int:
    """Write a fresh NCSD holding ``(partition_id, data)`` rows; return its size."""
    if not parts:
        raise ImageError("an NCSD needs at least one partition")
    if len(parts) > PARTITION_COUNT:
        raise ImageError(f"an NCSD holds at most {PARTITION_COUNT} partitions, got {len(parts)}")
    rows = layout([len(data) for _, data in parts])
    total = rows[-1][0] + -(-rows[-1][1] // MEDIA_UNIT) * MEDIA_UNIT
    header = build_header(
        [(partition_id, offset, size) for (partition_id, _), (offset, size) in zip(parts, rows)],
        media_id=parts[0][0],
        total=total,
    )
    dst.write(header)
    dst.write(header)
    dst.write(bytes(FIRST_PARTITION - 0x400))
    for (_, data), (_, size) in zip(parts, rows):
        dst.write(data)
        dst.write(bytes(-size % MEDIA_UNIT))
    return total


def trailing_size(fp) -> int:
    """End of the last partition, in bytes: the size a trimmed image should have."""
    fp.seek(0)
    header = NcsdHeader.parse(fp.read(0x400))
    if not header.partitions:
        raise ImageError("NCSD lists no partitions")
    end = max(part.offset + part.size for part in header.partitions)
    return -(-end // MEDIA_UNIT) * MEDIA_UNIT


def trim(fp) -> tuple[int, int]:
    """Drop the trailing 0xFF cart padding; return ``(before, after)``."""
    target = trailing_size(fp)
    fp.seek(0, 2)
    before = fp.tell()
    if before <= target:
        return before, before
    fp.truncate(target)
    return before, target


def pad(fp) -> tuple[int, int]:
    """Restore the full cart size recorded in the header; return ``(before, after)``."""
    fp.seek(0)
    header = NcsdHeader.parse(fp.read(0x400))
    fp.seek(0, 2)
    before = fp.tell()
    target = header.media_size or trailing_size(fp)
    if target <= before:
        return before, before
    fp.seek(before)
    remaining = target - before
    block = bytes([0xFF]) * (1 << 20)
    while remaining > 0:
        chunk = min(remaining, len(block))
        fp.write(block[:chunk])
        remaining -= chunk
    return before, target
