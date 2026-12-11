"""Format detection and the one entry point the CLI needs."""

from __future__ import annotations

from pathlib import Path

from .cia import process_cia
from .errors import UnsupportedFormatError
from .ncch import NcchHeader, NcchReport, process_ncch
from .ncsd import NcsdHeader, process_ncsd

FORMAT_NCSD = "ncsd"
FORMAT_NCCH = "ncch"
FORMAT_CIA = "cia"


def detect(fp) -> str:
    """Identify the container by its header."""
    fp.seek(0)
    head = fp.read(0x200)
    if len(head) >= 0x104:
        magic = head[0x100:0x104]
        if magic == b"NCSD":
            return FORMAT_NCSD
        if magic == b"NCCH":
            return FORMAT_NCCH
        if int.from_bytes(head[0:4], "little") == 0x2020:
            return FORMAT_CIA
    raise UnsupportedFormatError(
        "not a 3DS image: expected an NCSD (.3ds/.cci), NCCH (.cxi/.app) or CIA header"
    )


def process(
    fp,
    keys,
    *,
    mode: str,
    seeddb=None,
    target_method: int | None = None,
    fixed_key: bool | None = None,
    progress=None,
) -> tuple[str, list[NcchReport]]:
    """Decrypt or encrypt whatever container ``fp`` holds."""
    kind = detect(fp)
    if kind == FORMAT_NCSD:
        return kind, process_ncsd(
            fp,
            keys,
            mode=mode,
            seeddb=seeddb,
            target_method=target_method,
            fixed_key=fixed_key,
            progress=progress,
        )
    if kind == FORMAT_CIA:
        return kind, process_cia(
            fp,
            keys,
            mode=mode,
            seeddb=seeddb,
            target_method=target_method,
            fixed_key=bool(fixed_key),
            progress=progress,
        )
    return kind, [
        process_ncch(
            fp,
            0,
            keys,
            mode=mode,
            seeddb=seeddb,
            target_method=target_method,
            fixed_key=bool(fixed_key),
            progress=progress,
        )
    ]


def describe(path: Path, fp, keys=None) -> list[str]:
    """Human-readable summary for ``d3dse info``."""
    kind = detect(fp)
    lines = [f"format : {kind.upper()}", f"size   : {path.stat().st_size} bytes"]
    if kind == FORMAT_NCSD:
        fp.seek(0)
        header = NcsdHeader.parse(fp.read(0x400))
        lines.append(f"media  : id {header.media_id:016X}, {len(header.partitions)} partition(s)")
        for partition in header.partitions:
            fp.seek(partition.offset)
            ncch = NcchHeader.parse(fp.read(0x200))
            lines.append(
                f"  partition {partition.index}: {ncch.product_code or '?'} "
                f"title {ncch.program_id:016X} "
                f"({'decrypted' if ncch.flags.no_crypto else f'crypto 0x{ncch.flags.crypto_method:02X}'})"
            )
    elif kind == FORMAT_NCCH:
        fp.seek(0)
        ncch = NcchHeader.parse(fp.read(0x200))
        lines.append(
            f"ncch   : {ncch.product_code or '?'} title {ncch.program_id:016X} "
            f"({'decrypted' if ncch.flags.no_crypto else f'crypto 0x{ncch.flags.crypto_method:02X}'})"
        )
    else:
        from .cia import parse_cia

        header = parse_cia(fp, keys)
        lines.append(
            f"title  : {header.title_id:016X}, {len(header.contents)} content(s), "
            f"content layer {'encrypted' if header.encrypted else 'plain'}"
        )
    return lines
