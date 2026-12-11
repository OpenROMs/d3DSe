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
