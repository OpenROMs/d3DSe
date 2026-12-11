from __future__ import annotations

import io

import pytest

from d3dse.cia import parse_cia, process_cia
from d3dse.errors import ImageError, MissingKeyError

import builders


def _plain_contents() -> list[bytes]:
    return [
        builders.build_ncch(crypto_method=0x00, title_id=0x000400000F700100, no_crypto=True),
        builders.build_ncch(crypto_method=0x00, title_id=0x000400000F700200, no_crypto=True),
    ]


def _encrypted_contents() -> list[bytes]:
    return [
        builders.build_ncch(crypto_method=0x00, title_id=0x000400000F700100),
        builders.build_ncch(crypto_method=0x00, title_id=0x000400000F700200),
    ]


def test_parse_reads_the_ticket_and_tmd(keys):
    stream = io.BytesIO(builders.build_cia(_encrypted_contents()))
    header = parse_cia(stream, keys)
    assert header.title_id == 0x000400000F700100
    assert [content.index for content in header.contents] == [0, 1]
    assert header.encrypted


def test_decrypt_then_encrypt_round_trip(keys):
    original = builders.build_cia(_encrypted_contents())
    metadata = len(original) - sum(len(item) for item in _encrypted_contents())

    stream = io.BytesIO(original)
    reports = process_cia(stream, keys, mode="decrypt")
    assert [report.action for report in reports] == ["decrypted", "decrypted"]
    # Ticket and TMD are untouched; only the content bytes change.
    assert stream.getvalue() == original[:metadata] + b"".join(_plain_contents())

    stream = io.BytesIO(stream.getvalue())
    reports = process_cia(stream, keys, mode="encrypt")
    assert [report.action for report in reports] == ["encrypted", "encrypted"]
    assert stream.getvalue() == original


def test_decrypting_a_cia_twice_is_safe(keys):
    decrypted = io.BytesIO(builders.build_cia(_encrypted_contents()))
    process_cia(decrypted, keys, mode="decrypt")
    once = decrypted.getvalue()
    again = io.BytesIO(once)
    reports = process_cia(again, keys, mode="decrypt")
    assert again.getvalue() == once
    assert [report.action for report in reports] == ["skipped", "skipped"]


def test_missing_common_key_explains_the_slot(keys_without_common):
    stream = io.BytesIO(builders.build_cia(_encrypted_contents()))
    with pytest.raises(MissingKeyError) as excinfo:
        process_cia(stream, keys_without_common, mode="decrypt")
    assert "0x3D" in str(excinfo.value)


def test_unencrypted_content_layer_is_left_alone(keys):
    contents = _plain_contents()
    cia = bytearray(builders.build_cia(contents, title_key=bytes(16)))
    stream = io.BytesIO(bytes(cia))
    reports = process_cia(stream, keys, mode="decrypt")
    assert [report.action for report in reports] == ["skipped", "skipped"]
    assert stream.getvalue() == bytes(cia)


def test_inconsistent_content_sizes_are_refused(keys):
    image = bytearray(builders.build_cia(_encrypted_contents()))
    tmd_start = 0x2020 + 0x350
    first_chunk = tmd_start + (0xB34 - 2 * 0x30)
    image[first_chunk + 0x08 : first_chunk + 0x10] = (0x10).to_bytes(8, "little")
    with pytest.raises(ImageError) as excinfo:
        parse_cia(io.BytesIO(bytes(image)), keys)
    assert "refusing to guess" in str(excinfo.value)
