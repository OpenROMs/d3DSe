"""Command line interface shared by ``decrypt.py``, ``encrypt.py`` and ``d3dse.py``."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

from . import __version__
from .errors import D3DSeError
from .image import describe, process
from .keys import KeyMaterial, SeedDb
from .progress import Progress

METHODS = {0x00: "0x00 (original, 6.x)", 0x01: "0x01 (7.x)", 0x0A: "0x0A (New3DS 9.3)", 0x0B: "0x0B (New3DS 9.6)"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="d3dse",
        description="Decrypt or encrypt Nintendo 3DS images (.3ds/.cci/.cxi/.cia) with your own keys.",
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    progress = Progress(quiet=getattr(args, "quiet", False))
    try:
        keys = KeyMaterial.load(args.keys)
        seeddb_path = getattr(args, "seeddb", None)
        seeddb = SeedDb.load(seeddb_path) if seeddb_path else None
        if args.command == "info":
            return _info(args, keys, progress)
        return _transform(args, keys, seeddb, progress)
    except D3DSeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


def _info(args, keys, progress: Progress) -> int:
    if not args.input.is_file():
        print(f"error: {args.input} does not exist", file=sys.stderr)
        return 1
    with args.input.open("rb") as fp:
        lines = describe(args.input, fp, keys)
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
