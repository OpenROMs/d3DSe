"""Format detection and the one entry point the CLI needs."""

from __future__ import annotations

from pathlib import Path

from .cia import process_cia
from .errors import UnsupportedFormatError
from .ncch import NcchReport, process_ncch
from .ncsd import process_ncsd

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


def describe(path: Path, fp, keys=None, *, seeddb=None) -> list[str]:
    """Human-readable summary for ``d3dse info``."""
    from . import inspector

    try:
        report = inspector.inspect(fp, keys=keys, seeddb=seeddb)
    except Exception as exc:  # noqa: BLE001 - info must never crash on a damaged image
        raise UnsupportedFormatError(str(exc)) from exc
    lines = inspector.render(report)
    lines.insert(1, f"file   : {path.name}")
    return lines
