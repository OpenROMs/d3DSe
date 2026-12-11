from __future__ import annotations

import io

import pytest

from d3dse import exefs
from d3dse.errors import ImageError
from d3dse.ncch import NcchHeader, build_ncch, read_regions

import builders

FILES = {
    ".code": bytes(range(64)) * 8,
    "icon": b"\x44" * 0x100,
    "banner": b"\x55" * 0x40,
}


def test_round_trip_through_an_ncch():
    image = builders.build_ncch(no_crypto=True, exefs_files=FILES)
    regions = read_regions(io.BytesIO(image))

    assert regions.exefs_files == FILES


def test_the_table_lists_offsets_back_to_back():
    table = exefs.build_table(FILES)
    entries = exefs.entries(FILES)

    offset = 0
    for entry in entries:
        assert entry.offset == offset
        assert entry.size == len(FILES[entry.name])
        offset += entry.size
    assert table[0:5] == b".code"


def test_the_region_is_padded_to_a_media_unit():
    region = exefs.build(FILES)

    assert len(region) % 0x200 == 0
    assert len(region) >= 0x200 + sum(len(payload) for payload in FILES.values())


def test_more_than_ten_files_is_refused():
    too_many = {f"f{index}": b"x" for index in range(11)}

    with pytest.raises(ImageError, match="at most 10"):
        exefs.build_table(too_many)


def test_a_name_longer_than_eight_characters_is_refused():
    with pytest.raises(ImageError, match="1 to 8"):
        exefs.build_table({"toolongname": b"x"})


def test_a_non_ascii_name_is_refused():
    with pytest.raises(ImageError, match="ASCII"):
        exefs.build_table({"icön": b"x"})


def test_an_entry_past_the_end_of_the_region_is_reported():
    image = bytearray(builders.build_ncch(no_crypto=True, exefs_files=FILES))
    header = NcchHeader.parse(bytes(image[:0x200]))
    # Claim the first entry is far larger than the region really is.
    table_at = header.exefs_offset
    image[table_at + 0x0C : table_at + 0x10] = (0x100000).to_bytes(4, "little")

    with pytest.raises(ImageError, match="past the end"):
        exefs.read(io.BytesIO(bytes(image)), 0, header.exefs_offset, header.exefs_size)


def test_load_directory_reads_files_in_name_order(tmp_path):
    (tmp_path / "icon").write_bytes(b"i")
    (tmp_path / ".code").write_bytes(b"c")

    files = exefs.load_directory(tmp_path)

    assert list(files) == [".code", "icon"]


def test_load_directory_refuses_an_empty_directory(tmp_path):
    with pytest.raises(ImageError, match="no files"):
        exefs.load_directory(tmp_path)


def test_rebuilt_ncch_keeps_the_files_and_the_sizes_it_claims():
    image = builders.build_ncch(no_crypto=True, exefs_files=FILES)
    regions = read_regions(io.BytesIO(image))
    rebuilt = build_ncch(
        regions.header.raw,
        exheader=regions.exheader,
        exefs_files=regions.exefs_files,
        romfs=regions.romfs,
    )
    header = NcchHeader.parse(rebuilt[:0x200])

    assert header.content_size == len(rebuilt)
    assert header.exefs_size == -(-len(exefs.build(FILES)) // 0x200) * 0x200
    assert read_regions(io.BytesIO(rebuilt)).exefs_files == FILES
