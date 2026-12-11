"""Azahar ROM bundles: a base game, its updates and its DLC in one file.

Azahar 2127.0 added ``.bcci``, ``.bcxi`` and ``.bcia``: a plain USTAR archive
whose first member is a small ``metadata`` blob, followed by the base image and
any number of CIA files. The reader picks the base by extension (``.cci``,
``.cxi``, ``.3ds``, ``.app`` and the ``.z`` variants), then serves the other
members as if they had been installed.

The metadata blob is version 1: a one-byte version, then repeated
``{u8 type, u8 name_len, u16 data_len, name, data}`` records with ``type`` 1,
terminated by four zero bytes. d3DSe writes ``bundler``, ``date`` and
``mainfile`` — the same three Azahar itself writes.
"""

from __future__ import annotations

import io
import tarfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .errors import ImageError

METADATA_MEMBER = "metadata"
METADATA_VERSION = 1
ITEM_BINARY = 1
MAX_NAME = 99
BUNDLE_EXTENSIONS = (".bcci", ".bcxi", ".bcia")
BASE_EXTENSIONS = (".3ds", ".app", ".cci", ".cxi", ".zcci", ".zcxi")

EXTENSION_FOR_KIND = {
    "ncsd": "cci",
    "ncch": "cxi",
    "cia": "cia",
}


@dataclass(frozen=True)
class BundleEntry:
    name: str
    offset: int
    size: int

    @property
    def is_base(self) -> bool:
        return self.name.lower().endswith(BASE_EXTENSIONS)

    @property
    def kind(self) -> str:
        lowered = self.name.lower()
        if lowered.endswith(".cia"):
            return "cia"
        if lowered.endswith((".cci", ".3ds", ".app")):
            return "ncsd"
        if lowered.endswith((".cxi", ".zcci", ".zcxi")):
            return "ncch"
        return "unknown"

    def as_dict(self) -> dict:
        return {"name": self.name, "size": self.size, "kind": self.kind, "base": self.is_base}


def encode_metadata(items: dict[str, bytes]) -> bytes:
    out = bytearray([METADATA_VERSION])
    for name, data in items.items():
        raw_name = name.encode("utf-8")
        if not raw_name or len(raw_name) > 0xFF:
            raise ImageError(f"bundle metadata key {name!r} must be 1 to 255 bytes")
        if len(data) > 0xFFFF:
            raise ImageError(f"bundle metadata value for {name!r} is larger than 0xFFFF bytes")
        out += bytes([ITEM_BINARY, len(raw_name)])
        out += len(data).to_bytes(2, "little")
        out += raw_name
        out += data
    out += bytes(4)
    return bytes(out)


def decode_metadata(raw: bytes) -> dict[str, bytes]:
    if not raw:
        return {}
    version = raw[0]
    if version != METADATA_VERSION:
        raise ImageError(f"unsupported bundle metadata version {version}")
    items: dict[str, bytes] = {}
    cursor = 1
    while cursor + 4 <= len(raw):
        kind, name_len, data_len = raw[cursor], raw[cursor + 1], int.from_bytes(
            raw[cursor + 2 : cursor + 4], "little"
        )
        cursor += 4
        if kind == 0:
            break
        name = raw[cursor : cursor + name_len].decode("utf-8", "replace")
        cursor += name_len
        items[name] = raw[cursor : cursor + data_len]
        cursor += data_len
    return items


def is_bundle(fp) -> bool:
    """Is this file an Azahar ROM bundle rather than a plain image?"""
    position = fp.tell()
    try:
        fp.seek(0)
        head = fp.read(512)
        if len(head) < 512 or head[257:262] != b"ustar":
            return False
        fp.seek(0)
        with tarfile.open(fileobj=fp, mode="r:") as archive:
            names = archive.getnames()
        return METADATA_MEMBER in names
    except (tarfile.TarError, OSError):
        return False
    finally:
        fp.seek(position)


def list_entries(fp) -> list[BundleEntry]:
    """Every non-metadata member, in archive order."""
    position = fp.tell()
    entries: list[BundleEntry] = []
    try:
        fp.seek(0)
        with tarfile.open(fileobj=fp, mode="r:") as archive:
            for member in archive.getmembers():
                if not member.isfile() or member.name == METADATA_MEMBER:
                    continue
                entries.append(BundleEntry(member.name, member.offset_data, member.size))
    except tarfile.TarError as exc:
        raise ImageError(f"not a readable bundle: {exc}") from exc
    finally:
        fp.seek(position)
    return entries


def read_metadata(fp) -> dict[str, bytes]:
    position = fp.tell()
    try:
        fp.seek(0)
        with tarfile.open(fileobj=fp, mode="r:") as archive:
            try:
                member = archive.getmember(METADATA_MEMBER)
            except KeyError:
                return {}
            handle = archive.extractfile(member)
            return decode_metadata(handle.read() if handle else b"")
    except tarfile.TarError as exc:
        raise ImageError(f"not a readable bundle: {exc}") from exc
    finally:
        fp.seek(position)


def member_name(title_id: int | None, title: str, kind: str, *, compressed: bool = False) -> str:
    """The name Azahar gives a member: ``<title id> - <title>.<ext>``."""
    extension = EXTENSION_FOR_KIND.get(kind)
    if extension is None:
        raise ImageError(f"cannot name a bundle member of kind {kind!r}")
    if compressed:
        extension = "z" + extension
    prefix = f"{title_id:016X}" if title_id is not None else "unknown"
    cleaned = "".join(
        "_" if (ord(char) < 0x20 or char in '/\\:*?"<>|') else char for char in title
    ).strip()
    name = f"{prefix} - {cleaned}" if cleaned else prefix
    room = MAX_NAME - len(extension) - 1 - 5
    if len(name) > room:
        name = name[:room].rstrip()
    return f"{name}.{extension}"


def pack(dst, sources: list[tuple[Path, str, int | None, str]], *, bundler: str) -> dict:
    """Write a bundle from ``(path, kind, title id, title)`` rows.

    The first row is the base game: Azahar finds it by extension, and
    ``mainfile`` in the metadata records the choice.
    """
    if not sources:
        raise ImageError("a bundle needs at least one file")
    names: list[str] = []
    used: set[str] = set()
    for path, kind, title_id, title in sources:
        compressed = path.suffix.lower().startswith(".z")
        name = member_name(title_id, title, kind, compressed=compressed)
        base, suffix = name.rsplit(".", 1)
        attempt = 1
        while name in used:
            name = f"{base} ({attempt}).{suffix}"
            attempt += 1
        used.add(name)
        names.append(name)

    metadata = encode_metadata(
        {
            "bundler": bundler.encode("utf-8"),
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ").encode("ascii"),
            "mainfile": names[0].encode("utf-8"),
        }
    )

    total = 0
    with tarfile.open(fileobj=dst, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo(METADATA_MEMBER)
        info.size = len(metadata)
        info.mtime = int(datetime.now(timezone.utc).timestamp())
        archive.addfile(info, io.BytesIO(metadata))
        for (path, _kind, _title_id, _title), name in zip(sources, names):
            payload = path.read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = int(datetime.now(timezone.utc).timestamp())
            archive.addfile(info, io.BytesIO(payload))
            total += len(payload)
    return {"members": names, "mainfile": names[0], "bytes": total}


def unpack(src, outdir: Path) -> list[Path]:
    """Extract every member except the metadata blob, flattening the tree."""
    outdir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    src.seek(0)
    with tarfile.open(fileobj=src, mode="r:") as archive:
        for member in archive.getmembers():
            if not member.isfile() or member.name == METADATA_MEMBER:
                continue
            name = Path(member.name).name
            if not name or name in (".", ".."):
                raise ImageError(f"bundle member {member.name!r} has no usable file name")
            target = outdir / name
            handle = archive.extractfile(member)
            if handle is None:
                continue
            target.write_bytes(handle.read())
            written.append(target)
    if not written:
        raise ImageError("this bundle holds no files")
    return written
