"""Deep, read-only inspection: what is inside this image?

``d3dse info`` used to print three lines. This module answers the questions a
person actually asks of a 3DS image before touching it: which title is this,
is it encrypted, what partitions does the cart carry, what files are in the
ExeFS and the RomFS, and — for a CIA — what the ticket and TMD say.

Every step is defensive: an encrypted or damaged region produces a warning in
the report instead of an exception, because "I cannot read the RomFS because it
is still encrypted" is useful information, not a crash.
"""

from __future__ import annotations

from pathlib import Path

from . import bundle as bundle_mod
from .cia import parse_cia
from .errors import D3DSeError, ImageError
from .ncch import NcchHeader, read_regions
from .ncsd import NcsdHeader
from .romfs import RomFs, verify_hashes
from .smdh import Smdh


def inspect(fp, *, keys=None, seeddb=None) -> dict:
    """Build the report dict for whatever container ``fp`` holds."""
    if bundle_mod.is_bundle(fp):
        return _inspect_bundle(fp)
    fp.seek(0)
    head = fp.read(0x200)
    fp.seek(0, 2)
    size = fp.tell()
    if len(head) >= 0x104 and head[0x100:0x104] == b"NCSD":
        return _inspect_ncsd(fp, size, keys, seeddb)
    if len(head) >= 0x104 and head[0x100:0x104] == b"NCCH":
        return _inspect_ncch(fp, size, keys, seeddb)
    if int.from_bytes(head[0:4], "little") == 0x2020:
        return _inspect_cia(fp, size, keys)
    raise ImageError("not a 3DS image: expected NCSD, NCCH, CIA or an Azahar bundle")


def _inspect_ncsd(fp, size: int, keys, seeddb) -> dict:
    fp.seek(0)
    header = NcsdHeader.parse(fp.read(0x400))
    report: dict = {
        "format": "NCSD",
        "size": size,
        "mediaId": f"{header.media_id:016X}",
        "partitions": [],
        "warnings": [],
    }
    for partition in header.partitions:
        entry = {
            "index": partition.index,
            "titleId": f"{partition.partition_id:016X}",
            "offset": partition.offset,
            "size": partition.size,
        }
        entry.update(_partition_detail(fp, partition.offset, seeddb, report["warnings"]))
        report["partitions"].append(entry)
    if report["partitions"]:
        first = report["partitions"][0]
        report.setdefault("titleId", first.get("titleId"))
        if first.get("title"):
            report["title"] = first["title"]
        if first.get("publisher"):
            report["publisher"] = first["publisher"]
    return report


def _inspect_ncch(fp, size: int, keys, seeddb) -> dict:
    report: dict = {"format": "NCCH", "size": size, "warnings": []}
    report.update(_partition_detail(fp, 0, seeddb, report["warnings"]))
    report["titleId"] = report.get("titleId")
    return report


def _inspect_cia(fp, size: int, keys) -> dict:
    report: dict = {"format": "CIA", "size": size, "warnings": []}
    try:
        header = parse_cia(fp, keys)
    except D3DSeError as exc:
        report["warnings"].append(f"could not read the CIA header: {exc}")
        return report
    report.update(
        {
            "titleId": f"{header.title_id:016X}",
            "contents": [
                {"index": item.index, "offset": item.offset, "size": item.size}
                for item in header.contents
            ],
            "titleKey": "wrapped" if header.title_key is not None else "not available",
            "contentLayer": "encrypted" if header.encrypted else "plain",
            "certSize": header.cert_size,
            "ticketSize": header.ticket_size,
            "tmdSize": header.tmd_size,
        }
    )
    first = header.contents[0] if header.contents else None
    if first is not None:
        report["warnings"].append(
            "content titles are only readable after `d3dse decrypt`; the ExeFS and RomFS "
            "below describe the first content as stored"
            if not header.encrypted
            else "the content layer is CBC-encrypted, so per-content detail is skipped"
        )
        if not header.encrypted:
            detail = _partition_detail(fp, first.offset, None, report["warnings"])
            detail.pop("offset", None)
            report["firstContent"] = detail
            if detail.get("title"):
                report["title"] = detail["title"]
    return report


def _inspect_bundle(fp) -> dict:
    entries = bundle_mod.list_entries(fp)
    metadata = bundle_mod.read_metadata(fp)
    return {
        "format": "BUNDLE",
        "size": _size(fp),
        "bundle": {
            "mainfile": metadata.get("mainfile", b"").decode("utf-8", "replace"),
            "bundler": metadata.get("bundler", b"").decode("utf-8", "replace"),
            "date": metadata.get("date", b"").decode("utf-8", "replace"),
            "members": [entry.as_dict() for entry in entries],
        },
        "warnings": [],
    }


def _partition_detail(fp, offset: int, seeddb, warnings: list[str]) -> dict:
    """Header-level facts for one NCCH, plus ExeFS/RomFS detail when readable."""
    fp.seek(offset)
    raw = fp.read(0x200)
    if len(raw) < 0x200 or raw[0x100:0x104] != b"NCCH":
        warnings.append(f"no NCCH header at 0x{offset:X}")
        return {}
    header = NcchHeader.parse(raw)
    detail: dict = {
        "offset": offset,
        "productCode": header.product_code,
        "titleId": f"{header.program_id:016X}",
        "encrypted": not header.flags.no_crypto,
        "cryptoMethod": header.flags.crypto_method,
        "seedCrypto": header.flags.uses_seed,
        "exheaderSize": header.exheader_size,
        "exefs": {"offset": header.exefs_offset, "size": header.exefs_size},
        "romfs": {"offset": header.romfs_offset, "size": header.romfs_size},
    }
    if not header.flags.no_crypto:
        detail["note"] = "decrypt the image to read its ExeFS, RomFS and titles"
        return detail

    try:
        regions = read_regions(fp, offset)
    except D3DSeError as exc:
        warnings.append(f"could not read the decrypted regions: {exc}")
        return detail

    detail["exefs"]["files"] = [
        {"name": name, "size": len(payload)} for name, payload in regions.exefs_files.items()
    ]
    icon = regions.exefs_files.get("icon")
    if icon:
        smdh = Smdh.from_icon_file(icon)
        if smdh is not None:
            detail["title"] = smdh.title()
            detail["publisher"] = smdh.publisher()
            detail["languages"] = [
                entry.language for entry in smdh.titles if entry.short or entry.long
            ]
    if regions.romfs:
        detail["romfs"].update(_romfs_detail(regions.romfs, warnings))
    return detail


def _romfs_detail(region: bytes, warnings: list[str]) -> dict:
    if not region.strip(b"\x00"):
        return {"files": 0, "directories": 0, "contentBytes": 0, "hashes": "empty"}
    try:
        romfs = RomFs.parse(region)
    except D3DSeError as exc:
        return {"error": str(exc)}
    problems = verify_hashes(region)
    if problems:
        warnings.extend(problems)
    return {
        "files": romfs.file_count(),
        "directories": romfs.dir_count(),
        "contentBytes": romfs.total_size(),
        "hashes": "ok" if not problems else "mismatch",
    }


def _size(fp) -> int:
    position = fp.tell()
    fp.seek(0, 2)
    size = fp.tell()
    fp.seek(position)
    return size


# -- rendering ----------------------------------------------------------------


def render(report: dict) -> list[str]:
    """Turn the report into the lines ``d3dse info`` prints."""
    lines: list[str] = [f"format : {report['format']}", f"size   : {report['size']} bytes"]
    if report["format"] == "NCSD":
        partitions = report.get("partitions", [])
        lines.append(f"media  : id {report['mediaId']}, {len(partitions)} partition(s)")
        for entry in partitions:
            lines.extend(_render_partition(entry, indent="  "))
    elif report["format"] == "NCCH":
        lines.extend(_render_partition(report, indent="", standalone=True))
    elif report["format"] == "CIA":
        lines.extend(_render_cia(report))
    else:
        lines.extend(_render_bundle(report))
    if report.get("title"):
        lines.append(f"title  : {report['title']}")
    if report.get("publisher"):
        lines.append(f"publish: {report['publisher']}")
    for warning in report.get("warnings", []):
        lines.append(f"warning: {warning}")
    return lines


def _render_partition(entry: dict, *, indent: str, standalone: bool = False) -> list[str]:
    if not entry.get("titleId"):
        return [f"{indent}partition {entry.get('index', '?')}: unreadable"]
    state = "decrypted" if not entry.get("encrypted") else f"crypto 0x{entry['cryptoMethod']:02X}"
    prefix = f"{indent}partition {entry['index']}: " if not standalone else f"{indent}ncch   : "
    lines = [
        f"{prefix}{entry.get('productCode') or '?'} title {entry['titleId']} ({state})"
    ]
    detail = indent + "  "
    if entry.get("seedCrypto"):
        lines.append(f"{detail}seed   : yes")
    exefs = entry.get("exefs") or {}
    if exefs.get("size"):
        files = exefs.get("files") or []
        names = ", ".join(f"{item['name']} 0x{item['size']:X}" for item in files)
        lines.append(
            f"{detail}exefs  : 0x{exefs['size']:X} @ 0x{exefs['offset']:X}"
            + (f" ({names})" if names else "")
        )
    romfs = entry.get("romfs") or {}
    if romfs.get("size"):
        if "files" in romfs:
            lines.append(
                f"{detail}romfs  : 0x{romfs['size']:X} @ 0x{romfs['offset']:X} "
                f"({romfs['files']} file(s), {romfs['directories']} director"
                f"{'y' if romfs['directories'] == 1 else 'ies'}, "
                f"{romfs['contentBytes']} bytes, hashes {romfs.get('hashes', '?')})"
            )
        elif "error" in romfs:
            lines.append(
                f"{detail}romfs  : 0x{romfs['size']:X} @ 0x{romfs['offset']:X} "
                f"(not a RomFS: {romfs['error']})"
            )
        else:
            lines.append(f"{detail}romfs  : 0x{romfs['size']:X} @ 0x{romfs['offset']:X}")
    if entry.get("note"):
        lines.append(f"{detail}note   : {entry['note']}")
    return lines


def _render_cia(report: dict) -> list[str]:
    lines = []
    if report.get("titleId"):
        lines.append(f"title  : {report['titleId']}")
    if report.get("contents") is not None:
        lines.append(
            f"cia    : {len(report['contents'])} content(s), content layer "
            f"{report.get('contentLayer')}, title key {report.get('titleKey')}"
        )
        for item in report["contents"]:
            lines.append(
                f"  content {item['index']}: 0x{item['size']:X} bytes @ 0x{item['offset']:X}"
            )
    first = report.get("firstContent")
    if first:
        lines.extend(_render_partition({"index": 0, **first}, indent="  "))
    return lines


def _render_bundle(report: dict) -> list[str]:
    info = report.get("bundle") or {}
    lines = [
        f"bundle : base {info.get('mainfile') or '?'}, {len(info.get('members', []))} member(s)",
    ]
    if info.get("bundler"):
        lines.append(f"bundler: {info['bundler']} ({info.get('date') or 'no date'})")
    for member in info.get("members", []):
        marker = "base" if member["base"] else member["kind"]
        lines.append(f"  {member['name']}  ({marker}, {member['size']} bytes)")
    return lines


def report_path(path: Path, *, keys=None, seeddb=None) -> dict:
    with path.open("rb") as fp:
        return inspect(fp, keys=keys, seeddb=seeddb)
