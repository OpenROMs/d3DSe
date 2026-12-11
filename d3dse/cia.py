"""CIA containers: a ticket, a TMD and one or more NCCH contents.

CIA support is the least-travelled path in d3DSe: the content layer is AES-CBC
with the ticket's title key, and the ticket's own title key is AES-CBC encrypted
with the console common key (slot 0x3D) that only the user can supply.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .crypto import cbc_content, cbc_title_key
from .errors import ImageError, MissingKeyError
from .ncch import NcchReport, process_ncch
from .progress import Progress

HEADER_SIZE = 0x2020
TICKET_TITLE_ID = 0x1DC
TICKET_TITLE_KEY = 0x1BF
COMMON_KEY_SLOT = 0x3D
#: Where 3dbrew puts the content count. Older d3DSe builds wrote 0x1A2, so
#: the reader accepts either and prefers the documented one.
TMD_CONTENT_COUNT = 0x1DE
TMD_CONTENT_COUNT_LEGACY = 0x1A2
TMD_MINIMUM = 0x1A4
TMD_CHUNK = 0x30
CHUNK = 1 << 20


@dataclass(frozen=True)
class CiaContent:
    index: int
    offset: int
    size: int


@dataclass(frozen=True)
class CiaHeader:
    type: int
    version: int
    cert_size: int
    ticket_size: int
    tmd_size: int
    meta_size: int
    content_size: int
    content_mask: int
    ticket_offset: int
    tmd_offset: int
    content_offset: int
    title_id: int
    title_key: bytes | None
    contents: list[CiaContent] = field(default_factory=list)

    @property
    def encrypted(self) -> bool:
        """A zeroed title key means the contents carry no CIA-level crypto."""
        return bool(self.title_key) and self.title_key != bytes(16)


def parse_cia(fp, keys) -> CiaHeader:
    fp.seek(0)
    header = fp.read(HEADER_SIZE)
    if len(header) < HEADER_SIZE:
        raise ImageError("CIA header is truncated")
    if int.from_bytes(header[0:4], "little") != HEADER_SIZE:
        raise ImageError("not a CIA: header size field is not 0x2020")
    cert_size = int.from_bytes(header[0x08:0x0C], "little")
    ticket_size = int.from_bytes(header[0x0C:0x10], "little")
    tmd_size = int.from_bytes(header[0x10:0x14], "little")
    meta_size = int.from_bytes(header[0x14:0x18], "little")
    content_size = int.from_bytes(header[0x18:0x20], "little")
    content_mask = int.from_bytes(header[0x20:0x24], "little")
    ticket_offset = HEADER_SIZE + cert_size
    tmd_offset = ticket_offset + ticket_size
    content_offset = tmd_offset + tmd_size + meta_size

    fp.seek(ticket_offset)
    ticket = fp.read(ticket_size)
    fp.seek(tmd_offset)
    tmd = fp.read(tmd_size)
    if len(ticket) < TICKET_TITLE_KEY + 16 or len(tmd) < TMD_MINIMUM:
        raise ImageError("CIA ticket or TMD is truncated")

    title_id = int.from_bytes(ticket[TICKET_TITLE_ID : TICKET_TITLE_ID + 8], "big")
    encrypted_key = ticket[TICKET_TITLE_KEY : TICKET_TITLE_KEY + 16]
    title_key = None
    if encrypted_key != bytes(16):
        common = keys.key_x(COMMON_KEY_SLOT)
        if common is None:
            raise MissingKeyError(
                "this .cia encrypts its contents, so the console common key is required.\n"
                "Add `slot0x3DKeyX = <32 hex characters>` to your key file "
                "(and `slot0x3DKeyY` if your file splits them)."
            )
        title_key = cbc_title_key(common, title_id, encrypted_key)

    contents = _contents(tmd, content_mask, content_offset, content_size)
    return CiaHeader(
        type=int.from_bytes(header[0x04:0x06], "little"),
        version=int.from_bytes(header[0x06:0x08], "little"),
        cert_size=cert_size,
        ticket_size=ticket_size,
        tmd_size=tmd_size,
        meta_size=meta_size,
        content_size=content_size,
        content_mask=content_mask,
        ticket_offset=ticket_offset,
        tmd_offset=tmd_offset,
        content_offset=content_offset,
        title_id=title_id,
        title_key=title_key,
        contents=contents,
    )


def content_count(tmd: bytes) -> int:
    """Number of contents in a TMD, accepting both known count offsets."""
    count = int.from_bytes(tmd[TMD_CONTENT_COUNT : TMD_CONTENT_COUNT + 2], "big")
    if count:
        return count
    return int.from_bytes(tmd[TMD_CONTENT_COUNT_LEGACY : TMD_CONTENT_COUNT_LEGACY + 2], "big")


def _contents(tmd: bytes, mask: int, first_offset: int, total: int) -> list[CiaContent]:
    count = content_count(tmd)
    if count == 0:
        raise ImageError("CIA TMD lists no contents")
    tail = len(tmd) - count * TMD_CHUNK
    if tail < 0:
        raise ImageError("CIA TMD is too small for its content records")
    chunks = tmd[tail:]
    sizes: dict[int, int] = {}
    for position in range(count):
        record = chunks[position * TMD_CHUNK : (position + 1) * TMD_CHUNK]
        index = int.from_bytes(record[0x04:0x06], "little")
        sizes[index] = int.from_bytes(record[0x08:0x10], "little")

    contents: list[CiaContent] = []
    offset = first_offset
    for index in range(32):
        if not (mask >> index) & 1:
            continue
        size = sizes.get(index)
        if size is None:
            raise ImageError(f"CIA content index {index} is present in the mask but missing from the TMD")
        contents.append(CiaContent(index, offset, size))
        offset += size
    if offset - first_offset != total:
        raise ImageError(
            "CIA content sizes from the TMD do not add up to the header's content size "
            f"({offset - first_offset} != {total}); refusing to guess"
        )
    return contents


def cbc_layer_present(fp, header: CiaHeader) -> bool:
    """Is the content layer currently AES-CBC encrypted?

    A CIA has no flag for this, so look at the data: an NCCH header is readable
    only once the CBC layer is gone. The ticket keeps its title key either way,
    which is what lets ``encrypt`` put the layer back exactly as it was.
    """
    if not header.encrypted or not header.contents:
        return False
    fp.seek(header.contents[0].offset)
    return fp.read(0x104)[0x100:0x104] != b"NCCH"


def process_cia(
    fp,
    keys,
    *,
    mode: str,
    seeddb=None,
    target_method: int | None = None,
    fixed_key: bool = False,
    progress: Progress | None = None,
) -> list[NcchReport]:
    """Decrypt or encrypt the contents of a CIA in place."""
    header = parse_cia(fp, keys)
    cbc_now = cbc_layer_present(fp, header)
    if progress:
        if not header.encrypted:
            state = "no title key, contents left as they are"
        elif cbc_now:
            state = "encrypted"
        else:
            state = "already decrypted"
        progress.line(
            f"CIA: title {header.title_id:016X}, {len(header.contents)} content(s), "
            f"content layer {state}"
        )

    reports: list[NcchReport] = []
    for content in header.contents:
        label = f"content {content.index}"
        if mode == "decrypt" and cbc_now:
            _cbc_region(
                fp, content.offset, content.size, header.title_key, content.index,
                encrypt=False,
                report=_region_progress(progress, f"{label}: CBC", content.size),
            )
        report = process_ncch(
            fp,
            content.offset,
            keys,
            mode=mode,
            index=content.index,
            seeddb=seeddb,
            target_method=target_method,
            fixed_key=fixed_key,
            progress=progress,
        )
        if mode == "encrypt" and header.encrypted and not cbc_now and report.changed:
            _cbc_region(
                fp, content.offset, content.size, header.title_key, content.index,
                encrypt=True,
                report=_region_progress(progress, f"{label}: CBC", content.size),
            )
        reports.append(report)
    return reports


def _cbc_region(fp, offset: int, size: int, key: bytes, index: int, *, encrypt: bool, report) -> None:
    done = 0
    fp.seek(offset)
    while done < size:
        chunk = fp.read(min(CHUNK, size - done))
        if not chunk:
            raise ImageError(f"unexpected end of file inside CIA content at 0x{offset:X}")
        fp.seek(offset + done)
        fp.write(cbc_content(key, index, chunk, encrypt=encrypt))
        done += len(chunk)
        report(done)


def _region_progress(progress, label: str, total: int):
    if progress is None:
        return lambda done: None
    return progress.region(label, total)
