from __future__ import annotations

import io

import pytest

from d3dse import ncsd
from d3dse.errors import ImageError

import builders


def _padded_cart(padding: int = 0x2000) -> io.BytesIO:
    cart = builders.build_ncsd([builders.build_ncch(no_crypto=True)])
    body = bytearray(cart)
    body[0x104:0x108] = ((len(cart) + padding) // 0x200).to_bytes(4, "little")
    body[0x304:0x308] = body[0x104:0x108]
    return io.BytesIO(bytes(body) + b"\xFF" * padding)


def test_trimming_drops_the_trailing_padding():
    fp = _padded_cart(0x2000)
    before = len(fp.getvalue())

    old, new = ncsd.trim(fp)

    assert old == before
    assert new == before - 0x2000
    assert fp.getvalue()[-1] != 0xFF


def test_trimming_an_already_trimmed_image_does_nothing():
    cart = builders.build_ncsd([builders.build_ncch(no_crypto=True)])

    old, new = ncsd.trim(io.BytesIO(cart))

    assert old == new == len(cart)


def test_padding_restores_the_recorded_size():
    fp = _padded_cart(0x2000)
    ncsd.trim(fp)
    trimmed = len(fp.getvalue())

    old, new = ncsd.pad(fp)

    assert old == trimmed
    assert new == trimmed + 0x2000
    assert fp.getvalue()[-1] == 0xFF


def test_padding_an_image_that_is_already_full_does_nothing():
    cart = builders.build_ncsd([builders.build_ncch(no_crypto=True)])

    old, new = ncsd.pad(io.BytesIO(cart))

    assert old == new == len(cart)


def test_layout_starts_after_the_backup_header():
    rows = ncsd.layout([0x200, 0x400])

    assert rows[0][0] == 0x4000
    assert rows[1][0] == 0x4200


def test_update_partitions_are_recognised_by_title_id():
    game = builders.build_ncch(title_id=0x000400000F700100, no_crypto=True)
    update = builders.build_ncch(title_id=0x0004000E0F700100, no_crypto=True)

    assert ncsd.is_update_partition(update)
    assert not ncsd.is_update_partition(game)
    assert ncsd.partition_title_id(game) == 0x000400000F700100


def test_a_partition_without_an_ncch_header_is_not_mistaken_for_an_update():
    assert ncsd.partition_title_id(b"\x00" * 0x200) is None
    assert ncsd.is_update_partition(b"\x00" * 0x200) is False


def test_writing_a_container_produces_a_readable_header():
    game = builders.build_ncch(title_id=0x000400000F700100, no_crypto=True)
    dst = io.BytesIO()

    total = ncsd.write_container(dst, [(0x000400000F700100, game)])

    image = dst.getvalue()
    header = ncsd.NcsdHeader.parse(image[:0x400])
    assert total == len(image)
    assert header.media_id == 0x000400000F700100
    assert header.partitions[0].partition_id == 0x000400000F700100
    assert image[0x4000 : 0x4000 + len(game)] == game


def test_writing_a_container_needs_a_partition():
    with pytest.raises(ImageError, match="at least one"):
        ncsd.write_container(io.BytesIO(), [])


def test_more_than_eight_partitions_is_refused():
    with pytest.raises(ImageError, match="at most 8"):
        ncsd.write_container(io.BytesIO(), [(index, b"") for index in range(9)])
