from __future__ import annotations

import io

import pytest

from d3dse.image import describe
from d3dse.ncsd import NcsdHeader, process_ncsd

import builders


def _ncsd_bytes() -> bytes:
    return builders.build_ncsd(
        [
            builders.build_ncch(crypto_method=0x00, title_id=0x000400000F700100),
            builders.build_ncch(crypto_method=0x01, title_id=0x000400000F700200),
        ]
    )


def _plain_ncsd_bytes() -> bytes:
    return builders.build_ncsd(
        [
            builders.build_ncch(crypto_method=0x00, title_id=0x000400000F700100, no_crypto=True),
            builders.build_ncch(crypto_method=0x01, title_id=0x000400000F700200, no_crypto=True),
        ]
    )


def test_header_lists_both_partitions():
    header = NcsdHeader.parse(_ncsd_bytes()[:0x400])
    assert [partition.index for partition in header.partitions] == [0, 1]
    assert header.partitions[0].offset == 0x4000
    assert header.partitions[1].offset > header.partitions[0].offset


def test_decrypt_then_encrypt_round_trip(keys):
    original = _ncsd_bytes()
    stream = io.BytesIO(original)
    reports = process_ncsd(stream, keys, mode="decrypt")
    assert [report.action for report in reports] == ["decrypted", "decrypted"]
    assert stream.getvalue() == _plain_ncsd_bytes()

    stream = io.BytesIO(stream.getvalue())
    reports = process_ncsd(stream, keys, mode="encrypt")
    assert [report.action for report in reports] == ["encrypted", "encrypted"]
    assert stream.getvalue() == original


def test_partition_without_an_ncch_header_is_an_error(keys):
    image = bytearray(_ncsd_bytes())
    header = NcsdHeader.parse(bytes(image[:0x400]))
    second = header.partitions[1].offset
    image[second : second + 0x200] = bytes(0x200)  # wipe the second NCCH header
    stream = io.BytesIO(bytes(image))
    with pytest.raises(Exception) as excinfo:
        process_ncsd(stream, keys, mode="decrypt")
    assert "NCCH magic" in str(excinfo.value)


def test_describe_mentions_each_partition(tmp_path):
    path = tmp_path / "game.3ds"
    path.write_bytes(_ncsd_bytes())
    with path.open("rb") as fp:
        lines = describe(path, fp)
    text = "\n".join(lines)
    assert "NCSD" in text
    assert "partition 0" in text and "partition 1" in text
    assert "CTR-P-TEST" in text
