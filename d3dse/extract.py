"""Take a decrypted image apart on disk, and put it back together again.

``d3dse extract`` writes one directory per NCCH:

    header.bin      the 0x200-byte NCCH header, exactly as it was
    exheader.bin    the extended header, when the image has one
    exefs/          .code, icon, banner, ... as plain files
    romfs/          the file tree, directories and all

``d3dse rebuild`` reads that directory back and writes a fresh, hash-correct
NCCH (or NCSD, when the directory came from a cartridge image). Sizes, offsets
and the RomFS IVFC chain are recomputed, so a translator can drop a new file
into ``romfs/`` and get an image that boots instead of one that quietly fails.
"""

from __future__ import annotations

from pathlib import Path

from . import exefs, romfs
from .errors import ImageError
from .image import detect, FORMAT_NCSD, FORMAT_NCCH
from .ncch import NcchHeader, build_ncch, read_regions
from .ncsd import MEDIA_UNIT, NcsdHeader, build_header, layout
from .progress import Progress

HEADER_FILE = "header.bin"
EXHEADER_FILE = "exheader.bin"
EXEFS_DIR = "exefs"
ROMFS_DIR = "romfs"
NCSD_HEADER_FILE = "ncsd-header.bin"


def extract(fp, outdir: Path, *, partition: int | None = None) -> dict:
    """Write the parts of ``fp`` under ``outdir``; return a summary dict."""
    kind = detect(fp)
    outdir.mkdir(parents=True, exist_ok=True)
    if kind == FORMAT_NCCH:
        if partition not in (None, 0):
            raise ImageError("an NCCH has a single partition; drop --partition")
        return {"format": "NCCH", "partitions": [extract_ncch(fp, 0, outdir)]}
    if kind != FORMAT_NCSD:
        raise ImageError(
            "extract works on decrypted .3ds/.cci/.cxi images; convert the .cia first"
        )

    fp.seek(0)
    header = NcsdHeader.parse(fp.read(0x400))
    (outdir / NCSD_HEADER_FILE).write_bytes(_read(fp, 0, 0x400))
    chosen = header.partitions if partition is None else [p for p in header.partitions if p.index == partition]
    if not chosen:
        raise ImageError(f"this image has no partition {partition}")
    written = []
    for item in chosen:
        target = outdir / f"partition{item.index}"
        written.append(extract_ncch(fp, item.offset, target))
    return {"format": "NCSD", "partitions": written}


def extract_ncch(fp, offset: int, outdir: Path) -> dict:
    """Write one NCCH's header, ExHeader, ExeFS files and RomFS tree."""
    outdir.mkdir(parents=True, exist_ok=True)
    fp.seek(offset)
    raw = fp.read(0x200)
    header = NcchHeader.parse(raw)
    if not header.flags.no_crypto:
        raise ImageError(
            f"partition at 0x{offset:X} is still encrypted (crypto 0x{header.flags.crypto_method:02X}); "
            "run `d3dse decrypt` first"
        )
    regions = read_regions(fp, offset)
    (outdir / HEADER_FILE).write_bytes(raw)
    if regions.exheader:
        (outdir / EXHEADER_FILE).write_bytes(regions.exheader)

    exefs_files = 0
    if regions.exefs_files:
        target = outdir / EXEFS_DIR
        target.mkdir(parents=True, exist_ok=True)
        for name, payload in regions.exefs_files.items():
            (target / name).write_bytes(payload)
            exefs_files += 1

    romfs_files = 0
    if regions.romfs:
        try:
            tree = romfs.RomFs.parse(regions.romfs)
        except ImageError:
            tree = None
        if tree is not None:
            romfs_files = len(romfs.extract(tree, outdir / ROMFS_DIR))

    return {
        "titleId": f"{header.program_id:016X}",
        "productCode": header.product_code,
        "exefsFiles": exefs_files,
        "romfsFiles": romfs_files,
        "path": str(outdir),
    }


def rebuild(root: Path, dst, *, progress: Progress | None = None) -> dict:
    """Rebuild an image from a directory ``extract`` produced."""
    if not root.is_dir():
        raise ImageError(f"{root} is not a directory")
    if (root / NCSD_HEADER_FILE).exists():
        return _rebuild_ncsd(root, dst)
    image = _rebuild_ncch(root)
    dst.write(image)
    return {"format": "NCCH", "bytes": len(image)}


def _rebuild_ncch(directory: Path) -> bytes:
    header_path = directory / HEADER_FILE
    if not header_path.is_file():
        raise ImageError(f"{directory} has no {HEADER_FILE}; run `d3dse extract` first")
    exheader = b""
    if (directory / EXHEADER_FILE).is_file():
        exheader = (directory / EXHEADER_FILE).read_bytes()
    files: dict[str, bytes] = {}
    if (directory / EXEFS_DIR).is_dir():
        files = exefs.load_directory(directory / EXEFS_DIR)
    romfs_region = None
    if (directory / ROMFS_DIR).is_dir():
        romfs_region = romfs.build(romfs.load_directory(directory / ROMFS_DIR))
    return build_ncch(
        header_path.read_bytes(),
        exheader=exheader,
        exefs_files=files,
        romfs=romfs_region,
    )


def _rebuild_ncsd(root: Path, dst) -> dict:
    header = NcsdHeader.parse((root / NCSD_HEADER_FILE).read_bytes())
    directories = sorted(
        (item for item in root.iterdir() if item.is_dir() and item.name.startswith("partition")),
        key=lambda item: int(item.name.replace("partition", "")),
    )
    if not directories:
        raise ImageError(f"{root} holds no partition directories")
    images = [_rebuild_ncch(item) for item in directories]
    ids = []
    for item, image in zip(directories, images):
        index = int(item.name.replace("partition", ""))
        original = next((p for p in header.partitions if p.index == index), None)
        ids.append(original.partition_id if original else NcchHeader.parse(image[:0x200]).program_id)
    rows = layout([len(image) for image in images])
    total = rows[-1][0] + -(-rows[-1][1] // MEDIA_UNIT) * MEDIA_UNIT
    header_bytes = build_header(
        [(partition_id, offset, size) for partition_id, (offset, size) in zip(ids, rows)],
        media_id=header.media_id,
        total=total,
    )
    dst.write(header_bytes)
    dst.write(header_bytes)
    dst.write(bytes(0x4000 - 0x400))
    for image, (_, size) in zip(images, rows):
        dst.write(image)
        dst.write(bytes(-size % MEDIA_UNIT))
    return {"format": "NCSD", "partitions": len(images), "bytes": total}


def _read(fp, offset: int, size: int) -> bytes:
    position = fp.tell()
    fp.seek(offset)
    data = fp.read(size)
    fp.seek(position)
    return data
