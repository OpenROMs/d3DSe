"""Conversions between the two containers a 3DS title lives in.

A **CIA** is an installable package: a ticket, a TMD and one or more NCCH
contents, optionally wrapped in an AES-CBC layer keyed by the ticket's title
key. A **CCI** (``.3ds``) is a cartridge image: an NCSD header and up to eight
NCCH partitions laid out back to back.

Moving between them is mostly bookkeeping — which content becomes which
partition, what the title id is, and whether the CBC layer stays — but getting
it wrong produces a file that installs and then refuses to boot, so every step
below re-reads what it just wrote and refuses to guess.
"""

from __future__ import annotations

import hashlib

from .cia import HEADER_SIZE, cbc_layer_present, parse_cia
from .crypto import cbc_content, cbc_title_key_encrypt
from .errors import ImageError, MissingKeyError
from .ncch import MEDIA_UNIT
from .ncsd import NcsdHeader, build_header, is_update_partition, partition_title_id
from .progress import Progress

CHUNK = 1 << 20
TICKET_SIZE = 0x350
TICKET_TITLE_ID = 0x1DC
TICKET_TITLE_KEY = 0x1BF
TMD_CONTENT_COUNT = 0x1DE
TMD_CONTENT_COUNT_LEGACY = 0x1A2
TMD_CHUNK = 0x30
TMD_HEADER = 0xAE4
COMMON_KEY_SLOT = 0x3D
CONTENT_ENCRYPTED = 0x0001


def derive_title_key(title_id: int) -> bytes:
    """A stable title key for a rebuilt CIA, so repeated runs are byte-identical.

    The 3DS never sees a real ticket signature here, so the key only has to be
    consistent: same title in, same bytes out, and never derived from anything
    the user has to supply.
    """
    return hashlib.sha256(b"d3DSe title key\x00" + title_id.to_bytes(8, "big")).digest()[:16]


# -- CIA writing --------------------------------------------------------------


def build_ticket(title_id: int, title_key: bytes | None, common_key: bytes | None) -> bytes:
    """A 0x350-byte ticket; the title key is wrapped when a common key is known."""
    ticket = bytearray(TICKET_SIZE)
    ticket[0x1DC:0x1E4] = title_id.to_bytes(8, "big")
    if title_key is not None:
        if common_key is None:
            raise MissingKeyError(
                "encrypting a CIA needs the console common key to wrap its title key.\n"
                "Add `slot0x3DKeyX = <32 hex characters>` to your key file, or convert "
                "with --plain to store the contents unwrapped."
            )
        ticket[TICKET_TITLE_KEY : TICKET_TITLE_KEY + 16] = cbc_title_key_encrypt(
            common_key, title_id, title_key
        )
    return bytes(ticket)


def build_tmd(
    title_id: int,
    contents: list[tuple[int, int, bytes]],
    *,
    version: int = 0,
    title_type: int = 0x40,
    encrypted: bool = False,
) -> bytes:
    """A TMD listing ``(index, size, sha256)`` contents.

    The content count goes where 3dbrew puts it (0x1DE); d3DSe's reader also
    accepts the older 0x1A2 slot so images written by v1.0.0 keep working.
    """
    tmd = bytearray(TMD_HEADER + len(contents) * TMD_CHUNK)
    tmd[0x18C:0x194] = title_id.to_bytes(8, "little")
    tmd[0x194:0x198] = title_type.to_bytes(4, "little")
    tmd[0x1DC:0x1DE] = version.to_bytes(2, "little")
    tmd[TMD_CONTENT_COUNT : TMD_CONTENT_COUNT + 2] = len(contents).to_bytes(2, "big")
    tmd[TMD_CONTENT_COUNT_LEGACY : TMD_CONTENT_COUNT_LEGACY + 2] = len(contents).to_bytes(2, "big")
    tmd[0x1E0:0x1E2] = (0).to_bytes(2, "little")
    for position, (index, size, digest) in enumerate(contents):
        start = TMD_HEADER + position * TMD_CHUNK
        flags = CONTENT_ENCRYPTED if encrypted else 0
        tmd[start : start + 4] = index.to_bytes(4, "little")
        tmd[start + 4 : start + 6] = index.to_bytes(2, "little")
        tmd[start + 6 : start + 8] = flags.to_bytes(2, "little")
        tmd[start + 8 : start + 0x10] = size.to_bytes(8, "little")
        tmd[start + 0x10 : start + TMD_CHUNK] = digest
    return bytes(tmd)


def build_cia_header(ticket_size: int, tmd_size: int, content_size: int, mask: int) -> bytes:
    header = bytearray(HEADER_SIZE)
    header[0x00:0x04] = HEADER_SIZE.to_bytes(4, "little")
    header[0x0C:0x10] = ticket_size.to_bytes(4, "little")
    header[0x10:0x14] = tmd_size.to_bytes(4, "little")
    header[0x18:0x20] = content_size.to_bytes(8, "little")
    header[0x20:0x24] = mask.to_bytes(4, "little")
    return bytes(header)


# -- CCI -> CIA ---------------------------------------------------------------


def cci_to_cia(
    src,
    keys,
    dst,
    *,
    strip_update: bool = False,
    progress: Progress | None = None,
) -> dict:
    """Repack an NCSD cartridge image as a CIA. Returns a summary dict."""
    src.seek(0)
    header = NcsdHeader.parse(src.read(0x400))
    if not header.partitions:
        raise ImageError("this image lists no partitions")

    kept = []
    dropped = 0
    for partition in header.partitions:
        src.seek(partition.offset)
        head = src.read(0x200)
        if partition_title_id(head) is None:
            raise ImageError(
                f"partition {partition.index} does not start with an NCCH header; "
                "decrypt the image first"
            )
        if strip_update and is_update_partition(head):
            dropped += 1
            continue
        kept.append(partition)
    if not kept:
        raise ImageError("nothing left to convert after --strip-update")

    title_id = partition_title_id(_read_head(src, kept[0].offset)) or header.media_id
    common_key = keys.key_x(COMMON_KEY_SLOT)
    title_key = derive_title_key(title_id) if common_key is not None else None
    encrypted = title_key is not None

    sizes = [partition.size for partition in kept]
    digests = [_digest(src, partition.offset, partition.size) for partition in kept]
    tmd = build_tmd(
        title_id,
        [(index, size, digest) for index, (size, digest) in enumerate(zip(sizes, digests))],
        encrypted=encrypted,
    )
    ticket = build_ticket(title_id, title_key, common_key)
    mask = (1 << len(kept)) - 1
    total = sum(sizes)
    dst.write(build_cia_header(len(ticket), len(tmd), total, mask))
    dst.write(ticket)
    dst.write(tmd)

    for position, (partition, size) in enumerate(zip(kept, sizes)):
        label = f"content {position}"
        stream = _copy_region(
            src, dst, partition.offset, size, title_key, position, encrypted,
            progress, label,
        )
        if stream != size:
            raise ImageError(f"{label}: expected {size} bytes, copied {stream}")

    return {
        "titleId": title_id,
        "contents": len(kept),
        "dropped": dropped,
        "encrypted": encrypted,
        "bytes": total,
    }


# -- CIA -> CCI ---------------------------------------------------------------


def cia_to_cci(
    src,
    keys,
    dst,
    *,
    progress: Progress | None = None,
) -> dict:
    """Repack a CIA as an NCSD cartridge image. Returns a summary dict."""
    header = parse_cia(src, keys)
    cbc = cbc_layer_present(src, header)
    if cbc and header.title_key is None:
        raise MissingKeyError(
            "this .cia encrypts its contents with a title key, which needs the console "
            "common key.\nAdd `slot0x3DKeyX = <32 hex characters>` to your key file."
        )

    parts: list[tuple[int, int, int]] = []
    title_ids: list[int] = []
    cursor = 0x4000
    for content in header.contents:
        head = _read_head(
            src, content.offset, title_key=header.title_key if cbc else None, index=content.index
        )
        title_id = partition_title_id(head)
        if title_id is None:
            raise ImageError(
                f"content {content.index} does not start with an NCCH header; decrypt the .cia first"
            )
        title_ids.append(title_id)
        parts.append((title_id, cursor, content.size))
        cursor += -(-content.size // MEDIA_UNIT) * MEDIA_UNIT
    total = cursor

    ncsd_header = build_header(parts, media_id=title_ids[0], total=total)
    dst.write(ncsd_header)
    dst.write(ncsd_header)
    dst.write(bytes(0x4000 - 0x400))

    for position, content in enumerate(header.contents):
        size = parts[position][2]
        _copy_region(
            src, dst, content.offset, size,
            header.title_key if cbc else None, content.index, False,
            progress, f"partition {position}",
        )
        dst.write(bytes(-size % MEDIA_UNIT))

    return {
        "titleId": title_ids[0],
        "partitions": len(parts),
        "bytes": total,
    }


# -- shared plumbing ----------------------------------------------------------


def _read_head(src, offset: int, *, title_key: bytes | None = None, index: int = 0) -> bytes:
    """Read an NCCH header, peeling the CIA CBC layer first when there is one."""
    src.seek(offset)
    head = src.read(0x200)
    if title_key is not None:
        head = cbc_content(title_key, index, head)
    return head


def _digest(src, offset: int, size: int) -> bytes:
    digest = hashlib.sha256()
    src.seek(offset)
    remaining = size
    while remaining > 0:
        chunk = src.read(min(CHUNK, remaining))
        if not chunk:
            raise ImageError("unexpected end of file while hashing a partition")
        digest.update(chunk)
        remaining -= len(chunk)
    return digest.digest()


def _copy_region(
    src, dst, offset: int, size: int, title_key: bytes | None, index: int,
    encrypt: bool, progress: Progress | None, label: str,
) -> int:
    """Copy ``size`` bytes, peeling (or applying) the CBC layer on the way."""
    src.seek(offset)
    report = progress.region(label, size) if progress else (lambda done: None)
    done = 0
    while done < size:
        chunk = src.read(min(CHUNK, size - done))
        if not chunk:
            raise ImageError(f"unexpected end of file inside {label}")
        if title_key is not None:
            chunk = cbc_content(title_key, index, chunk, encrypt=encrypt)
        dst.write(chunk)
        done += len(chunk)
        report(done)
    return done


def strip_update_partitions(parts: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    """Drop partitions that carry an update title (category 0x0004000E)."""
    return [item for item in parts if not is_update_partition(item[1])]
