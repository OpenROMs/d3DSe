"""Command line interface shared by ``decrypt.py``, ``encrypt.py`` and ``d3dse.py``."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from . import __version__
from . import bundle as bundle_mod
from . import convert, extract, inspector, ncsd
from .errors import D3DSeError
from .image import describe, process
from .keys import KeyMaterial, SeedDb
from .progress import Progress

METHODS = {0x00: "0x00 (original, 6.x)", 0x01: "0x01 (7.x)", 0x0A: "0x0A (New3DS 9.3)", 0x0B: "0x0B (New3DS 9.6)"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="d3dse",
        description=(
            "Decrypt, convert and inspect Nintendo 3DS images "
            "(.3ds/.cci/.cxi/.cia) with your own keys."
        ),
    )
    parser.add_argument("--version", action="version", version=f"d3DSe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("decrypt", "remove the encryption layer"),
        ("encrypt", "re-apply the encryption layer"),
        ("info", "describe an image without changing it"),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("input", type=Path, help="image to read")
        cmd.add_argument("--keys", type=Path, help="aes_keys.txt (default: $D3DSE_KEYS or ~/.3ds/aes_keys.txt)")
        # nargs="?" keeps the option usable when a wrapper substitutes an empty
        # value or omits it entirely (the OpenROM plugin runner does both).
        cmd.add_argument(
            "--seeddb",
            nargs="?",
            const="",
            default=None,
            help="seeddb.bin for seed-encrypted titles",
        )
        cmd.add_argument("--quiet", action="store_true", help="only report the final result")
        if name != "info":
            cmd.add_argument(
                "-o",
                "--output",
                nargs="?",
                const="",
                help="output file, or a directory to write <name>.<command>ed<ext> into",
            )
            cmd.add_argument("--in-place", action="store_true", help="rewrite the input file")
            cmd.add_argument("--force", action="store_true", help="overwrite an existing output file")
        if name == "encrypt":
            cmd.add_argument(
                "--crypto-method",
                type=lambda value: int(value, 0),
                choices=sorted(METHODS),
                help="crypto method to apply; default restores the NCSD backup flags or 0x00",
            )
            cmd.add_argument("--fixed-key", action="store_true", help="use the fixed (zero) key")
        if name == "info":
            cmd.add_argument("--json", action="store_true", help="print the report as JSON")

    cmd = sub.add_parser("extract", help="unpack ExeFS and RomFS into a directory tree")
    cmd.add_argument("input", type=Path, help="decrypted .3ds/.cci/.cxi image")
    cmd.add_argument("-o", "--out", type=Path, required=True, help="directory to write into")
    cmd.add_argument("--partition", type=int, help="only this NCSD partition")
    _common(cmd)

    cmd = sub.add_parser("rebuild", help="pack an extracted directory back into an image")
    cmd.add_argument("directory", type=Path, help="a directory written by `d3dse extract`")
    cmd.add_argument("-o", "--out", type=Path, required=True, help="image to write")
    cmd.add_argument("--force", action="store_true", help="overwrite an existing output file")
    _common(cmd)

    cmd = sub.add_parser("cia-to-cci", help="repack an installable .cia as a .cci/.3ds cartridge image")
    cmd.add_argument("input", type=Path, help=".cia to convert")
    cmd.add_argument("-o", "--out", type=Path, required=True, help="image to write")
    cmd.add_argument(
        "--trim",
        action="store_true",
        help="drop the trailing 0xFF cart padding from the result (a no-op when it is already tight)",
    )
    cmd.add_argument(
        "--pad",
        "--untrim",
        dest="pad",
        action="store_true",
        help="restore the full cart size the header records (a no-op when it is already full-size)",
    )
    cmd.add_argument("--force", action="store_true", help="overwrite an existing output file")
    _common(cmd)

    cmd = sub.add_parser("cci-to-cia", help="repack a .cci/.3ds cartridge image as a .cia")
    cmd.add_argument("input", type=Path, help="cartridge image to convert")
    cmd.add_argument("-o", "--out", type=Path, required=True, help=".cia to write")
    cmd.add_argument("--strip-update", action="store_true", help="leave the update partition out")
    cmd.add_argument("--plain", action="store_true", help="store contents without a CBC layer")
    cmd.add_argument("--force", action="store_true", help="overwrite an existing output file")
    _common(cmd)

    for name, aliases, help_text in (
        ("trim", (), "drop the trailing 0xFF cart padding"),
        ("pad", ("untrim",), "restore the full cart size the header records"),
    ):
        cmd = sub.add_parser(name, aliases=aliases, help=help_text)
        cmd.add_argument("input", type=Path, help="cartridge image to rewrite")
        cmd.add_argument("-o", "--out", type=Path, help="write a copy here instead of rewriting in place")
        cmd.add_argument("--force", action="store_true", help="overwrite an existing output file")
        _common(cmd)

    cmd = sub.add_parser(
        "bundle", help="pack a game, its updates and DLC into one Azahar .bcci/.bcxi/.bcia"
    )
    cmd.add_argument("inputs", type=Path, nargs="+", help="base image first, then any .cia files")
    cmd.add_argument("-o", "--out", type=Path, required=True, help="bundle to write")
    cmd.add_argument("--force", action="store_true", help="overwrite an existing output file")
    _common(cmd)

    cmd = sub.add_parser("unbundle", help="unpack an Azahar ROM bundle into its members")
    cmd.add_argument("input", type=Path, help=".bcci/.bcxi/.bcia file")
    cmd.add_argument("-o", "--out", type=Path, required=True, help="directory to write into")
    cmd.add_argument("--force", action="store_true", help="overwrite existing member files")
    _common(cmd)

    cmd = sub.add_parser("merge-seeds", help="combine seeddb.bin files into one")
    cmd.add_argument("inputs", type=Path, nargs="+", help="seeddb.bin files, later ones win")
    cmd.add_argument("-o", "--out", type=Path, required=True, help="seeddb.bin to write")
    cmd.add_argument("--force", action="store_true", help="overwrite an existing output file")
    _common(cmd)
    return parser


def _common(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument("--keys", type=Path, help="aes_keys.txt (default: $D3DSE_KEYS or ~/.3ds/aes_keys.txt)")
    cmd.add_argument(
        "--seeddb",
        nargs="?",
        const="",
        default=None,
        help="seeddb.bin for seed-encrypted titles",
    )
    cmd.add_argument("--quiet", action="store_true", help="only report the final result")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    progress = Progress(quiet=getattr(args, "quiet", False))
    try:
        keys = _load_keys(args, required=args.command in ("decrypt", "encrypt"))
        seeddb_path = getattr(args, "seeddb", None)
        seeddb = SeedDb.load(seeddb_path) if seeddb_path else None
        if args.command == "info":
            return _info(args, keys, seeddb, progress)
        if args.command in ("decrypt", "encrypt"):
            return _transform(args, keys, seeddb, progress)
        handler = {
            "extract": _extract,
            "rebuild": _rebuild,
            "cia-to-cci": _cia_to_cci,
            "cci-to-cia": _cci_to_cia,
            "trim": _trim,
            "pad": _pad,
            "untrim": _pad,
            "bundle": _bundle,
            "unbundle": _unbundle,
            "merge-seeds": _merge_seeds,
        }[args.command]
        return handler(args, keys, seeddb, progress)
    except D3DSeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


def _load_keys(args, *, required: bool) -> KeyMaterial:
    """Read the key file, tolerating its absence for commands that do not need it."""
    try:
        return KeyMaterial.load(args.keys)
    except D3DSeError:
        if required or args.keys is not None:
            raise
        return KeyMaterial()


# -- decrypt, encrypt, info ---------------------------------------------------


def _info(args, keys, seeddb, progress: Progress) -> int:
    if not args.input.is_file():
        print(f"error: {args.input} does not exist", file=sys.stderr)
        return 1
    report = inspector.report_path(args.input, keys=keys, seeddb=seeddb)
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return 0
    with args.input.open("rb") as fp:
        lines = describe(args.input, fp, keys, seeddb=seeddb)
    progress.line(f"d3DSe {__version__} — info")
    progress.line(f"input  : {args.input}")
    for line in lines:
        progress.line(line)
    progress.line(f"keys   : {keys.describe()}")
    return 0


def _transform(args, keys, seeddb, progress: Progress) -> int:
    source: Path = args.input
    if not source.is_file():
        print(f"error: {source} does not exist", file=sys.stderr)
        return 1

    if args.in_place and args.output:
        print("error: --in-place and --output cannot be combined", file=sys.stderr)
        return 2
    target = source if args.in_place else _resolve_output(source, args.output, args.command)
    if target.exists() and not args.in_place and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 1

    progress.line(f"d3DSe {__version__} — {args.command}")
    progress.line(f"input  : {source} ({_human(source.stat().st_size)})")
    progress.line(f"output : {target}")
    progress.line(f"keys   : {keys.describe()}")
    for warning in keys.warnings:
        progress.line(f"warning: {warning}")
    if seeddb is not None:
        progress.line(f"seeddb : {len(seeddb.seeds)} seed(s)")

    created = False
    if not args.in_place:
        shutil.copyfile(source, target)
        created = True

    try:
        with target.open("r+b") as fp:
            kind, reports = process(
                fp,
                keys,
                mode=args.command,
                seeddb=seeddb,
                target_method=getattr(args, "crypto_method", None),
                fixed_key=getattr(args, "fixed_key", None),
                progress=progress,
            )
            fp.flush()
    except D3DSeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if created:
            target.unlink(missing_ok=True)
        return 1

    for report in reports:
        where = "image" if report.index is None else f"partition {report.index}"
        progress.line(f"{where}: {report.summary()}")

    changed = sum(1 for report in reports if report.changed)
    progress.line(f"container: {kind.upper()}, {len(reports)} partition(s), {changed} changed")
    if changed == 0:
        if created:
            target.unlink(missing_ok=True)
        progress.result(f"result: nothing to do ({args.command} skipped every partition)")
        return 0
    progress.result(f"result: ok -> {target}")
    return 0


# -- extract, rebuild ---------------------------------------------------------


def _extract(args, keys, seeddb, progress: Progress) -> int:
    if not args.input.is_file():
        print(f"error: {args.input} does not exist", file=sys.stderr)
        return 1
    with args.input.open("rb") as fp:
        summary = extract.extract(fp, args.out, partition=args.partition)
    progress.line(f"d3DSe {__version__} — extract")
    progress.line(f"input  : {args.input}")
    progress.line(f"output : {args.out}")
    for part in summary["partitions"]:
        progress.line(
            f"partition: {part['titleId']} {part['productCode'] or '?'} — "
            f"{part['exefsFiles']} ExeFS file(s), {part['romfsFiles']} RomFS file(s)"
        )
    progress.result(f"result: ok -> {args.out}")
    return 0


def _rebuild(args, keys, seeddb, progress: Progress) -> int:
    target: Path = args.out
    if target.exists() and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    progress.line(f"d3DSe {__version__} — rebuild")
    progress.line(f"input  : {args.directory}")
    progress.line(f"output : {target}")
    try:
        with target.open("wb") as fp:
            summary = extract.rebuild(args.directory, fp)
    except D3DSeError:
        target.unlink(missing_ok=True)
        raise
    progress.line(f"container: {summary['format']}, {summary['bytes']} bytes")
    progress.result(f"result: ok -> {target}")
    return 0


# -- conversion ---------------------------------------------------------------


def _cia_to_cci(args, keys, seeddb, progress: Progress) -> int:
    target: Path = args.out
    if target.exists() and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    progress.line(f"d3DSe {__version__} — cia-to-cci")
    progress.line(f"input  : {args.input}")
    progress.line(f"output : {target}")
    try:
        with args.input.open("rb") as src, target.open("wb") as dst:
            summary = convert.cia_to_cci(src, keys, dst, progress=progress)
    except D3DSeError:
        target.unlink(missing_ok=True)
        raise
    progress.line(
        f"title  : {summary['titleId']:016X}, {summary['partitions']} partition(s), "
        f"{summary['bytes']} bytes"
    )
    if args.trim or args.pad:
        with target.open("r+b") as fp:
            before, after = (ncsd.trim if args.trim else ncsd.pad)(fp)
        progress.line(f"size   : {before} -> {after} bytes")
    progress.result(f"result: ok -> {target}")
    return 0


def _cci_to_cia(args, keys, seeddb, progress: Progress) -> int:
    target: Path = args.out
    if target.exists() and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    progress.line(f"d3DSe {__version__} — cci-to-cia")
    progress.line(f"input  : {args.input}")
    progress.line(f"output : {target}")
    if args.plain:
        keys = KeyMaterial(entries=dict(keys.entries), named=dict(keys.named), source=keys.source)
        keys.entries.pop((convert.COMMON_KEY_SLOT, "x"), None)
    try:
        with args.input.open("rb") as src, target.open("wb") as dst:
            summary = convert.cci_to_cia(
                src, keys, dst, strip_update=args.strip_update, progress=progress
            )
    except D3DSeError:
        target.unlink(missing_ok=True)
        raise
    detail = f"title  : {summary['titleId']:016X}, {summary['contents']} content(s), "
    detail += f"layer {'encrypted' if summary['encrypted'] else 'plain'}"
    if summary["dropped"]:
        detail += f", {summary['dropped']} update partition(s) dropped"
    progress.line(detail)
    progress.result(f"result: ok -> {target}")
    return 0


# -- trim, pad ----------------------------------------------------------------


def _trim(args, keys, seeddb, progress: Progress) -> int:
    return _resize(args, progress, ncsd.trim, "trim")


def _pad(args, keys, seeddb, progress: Progress) -> int:
    return _resize(args, progress, ncsd.pad, "pad")


def _resize(args, progress: Progress, operation, name: str) -> int:
    if not args.input.is_file():
        print(f"error: {args.input} does not exist", file=sys.stderr)
        return 1
    target: Path = args.out or args.input
    if target != args.input:
        if target.exists() and not args.force:
            print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
            return 1
        shutil.copyfile(args.input, target)
    progress.line(f"d3DSe {__version__} — {name}")
    progress.line(f"input  : {args.input}")
    progress.line(f"output : {target}")
    try:
        with target.open("r+b") as fp:
            before, after = operation(fp)
    except D3DSeError:
        if target != args.input:
            target.unlink(missing_ok=True)
        raise
    if before == after:
        progress.result(f"result: nothing to do ({name} would not change {target.name})")
        return 0
    progress.line(f"size   : {before} -> {after} bytes")
    progress.result(f"result: ok -> {target}")
    return 0


# -- bundles ------------------------------------------------------------------


def _bundle(args, keys, seeddb, progress: Progress) -> int:
    target: Path = args.out
    if target.exists() and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    sources = []
    progress.line(f"d3DSe {__version__} — bundle")
    # Optional UI pickers arrive as a single empty argument, which argparse
    # turns into Path("."); drop those rather than failing on a path that was
    # never chosen.
    paths = [path for path in args.inputs if str(path) not in ("", ".")]
    if not paths:
        print("error: bundle needs at least a base image", file=sys.stderr)
        return 1
    for path in paths:
        if not path.is_file():
            print(f"error: {path} does not exist", file=sys.stderr)
            return 1
        report = inspector.report_path(path, keys=keys, seeddb=seeddb)
        kind = {"NCSD": "ncsd", "NCCH": "ncch", "CIA": "cia"}.get(report["format"])
        if kind is None:
            print(
                f"error: {path} is a {report['format']}, which cannot go into a bundle",
                file=sys.stderr,
            )
            return 1
        title_id = int(report["titleId"], 16) if report.get("titleId") else None
        title = report.get("title") or ""
        sources.append((path, kind, title_id, title))
        progress.line(f"member : {path.name} ({kind}, {title or 'untitled'})")
    with target.open("wb") as dst:
        summary = bundle_mod.pack(dst, sources, bundler=f"d3DSe {__version__}")
    progress.line(f"main   : {summary['mainfile']}")
    progress.result(f"result: ok -> {target}")
    return 0


def _unbundle(args, keys, seeddb, progress: Progress) -> int:
    if not args.input.is_file():
        print(f"error: {args.input} does not exist", file=sys.stderr)
        return 1
    progress.line(f"d3DSe {__version__} — unbundle")
    progress.line(f"input  : {args.input}")
    progress.line(f"output : {args.out}")
    with args.input.open("rb") as src:
        written = bundle_mod.unpack(src, args.out)
    for path in written:
        progress.line(f"member : {path.name}")
    progress.result(f"result: ok -> {args.out} ({len(written)} member(s))")
    return 0


def _merge_seeds(args, keys, seeddb, progress: Progress) -> int:
    target: Path = args.out
    if target.exists() and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    merged = SeedDb()
    for path in args.inputs:
        if not path.is_file():
            print(f"error: {path} does not exist", file=sys.stderr)
            return 1
        merged = merged.merged_with(SeedDb.load(path))
    target.write_bytes(merged.to_bytes())
    progress.line(f"d3DSe {__version__} — merge-seeds")
    progress.line(f"output : {target}")
    progress.result(f"result: ok -> {target} ({len(merged.seeds)} seed(s))")
    return 0


# -- helpers ------------------------------------------------------------------


def _resolve_output(source: Path, requested: str | None, command: str) -> Path:
    """Honour an explicit file, a directory, or fall back to the default name."""
    if not requested:
        return _default_output(source, command)
    candidate = Path(requested)
    if candidate.is_dir() or requested.endswith(("/", os.sep)):
        return candidate / _default_output(source, command).name
    return candidate


def _default_output(source: Path, command: str) -> Path:
    suffix = source.suffix or ".bin"
    stem = source.name[: -len(suffix)] if source.suffix else source.name
    return source.with_name(f"{stem}.{command}ed{suffix}")


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"
