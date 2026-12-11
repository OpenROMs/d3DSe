from __future__ import annotations

import struct
from hashlib import sha256

import pytest

from d3dse import romfs
from d3dse.errors import ImageError

TREE = {
    "readme.txt": b"hello romfs",
    "data/empty.bin": b"",
    "data/nested/deep.bin": bytes(range(256)) * 40,
    "ünïcode/naïve.txt": b"utf-16 names work",
}


def test_round_trip_preserves_every_file():
    region = romfs.build(TREE)
    parsed = romfs.RomFs.parse(region)

    assert parsed.files() == TREE
    assert parsed.file_count() == len(TREE)
    assert parsed.dir_count() == 3  # data, data/nested, ünïcode


def test_level_three_starts_one_block_in_and_holds_the_metadata_header():
    region = romfs.build(TREE)
    header = romfs.IvfcHeader.parse(region)

    assert region[0:4] == b"IVFC"
    assert header.level3_offset() == 0x1000
    assert struct.unpack("<I", region[0x1000:0x1004])[0] == romfs.META_HEADER_SIZE


def test_metadata_tables_are_laid_out_in_the_documented_order():
    region = romfs.build(TREE)
    meta = romfs.MetaHeader.parse(region[0x1000 : 0x1000 + romfs.META_HEADER_SIZE])

    assert meta.dir_hash_offset == romfs.META_HEADER_SIZE
    assert meta.dir_meta_offset == meta.dir_hash_offset + meta.dir_hash_size
    assert meta.file_hash_offset == meta.dir_meta_offset + meta.dir_meta_size
    assert meta.file_meta_offset == meta.file_hash_offset + meta.file_hash_size
    assert meta.data_offset % romfs.DATA_ALIGN == 0
    assert meta.data_offset >= meta.file_meta_offset + meta.file_meta_size


def test_root_directory_entry_points_at_itself():
    region = romfs.build(TREE)
    meta = romfs.MetaHeader.parse(region[0x1000 : 0x1000 + romfs.META_HEADER_SIZE])
    start = 0x1000 + meta.dir_meta_offset
    parent, sibling = struct.unpack("<2I", region[start : start + 8])

    assert parent == 0
    assert sibling == 0xFFFFFFFF


def test_hash_chain_is_valid_and_detects_tampering():
    region = romfs.build(TREE)

    assert romfs.verify_hashes(region) == []

    damaged = bytearray(region)
    damaged[0x1000 + 0x40] ^= 0xFF
    assert romfs.verify_hashes(bytes(damaged)) != []


def test_master_hash_covers_the_level_one_table():
    region = romfs.build(TREE)
    header = romfs.IvfcHeader.parse(region)

    level1_at = header.level3_offset() + header.levels[2].size
    level1 = region[level1_at : level1_at + header.levels[0].size]
    master = region[0x60 : 0x60 + header.master_hash_size]

    assert master == sha256(level1.ljust(romfs.BLOCK, b"\x00")).digest()


def test_a_region_without_the_magic_is_refused():
    with pytest.raises(ImageError, match="IVFC"):
        romfs.RomFs.parse(b"\x33" * 0x800)


def test_path_traversal_is_refused():
    with pytest.raises(ImageError, match="\\.\\."):
        romfs.build({"../escape.txt": b"nope"})


def test_paths_that_normalise_to_the_same_file_are_refused():
    with pytest.raises(ImageError, match="duplicate"):
        romfs.build({"a/b.txt": b"1", "./a/b.txt": b"2"})


def test_files_are_readable_from_disk(tmp_path):
    source = tmp_path / "romfs"
    (source / "data").mkdir(parents=True)
    (source / "data" / "x.bin").write_bytes(b"xyz")
    (source / "top.txt").write_bytes(b"top")

    tree = romfs.load_directory(source)
    parsed = romfs.RomFs.parse(romfs.build(tree))

    assert parsed.files() == {"data/x.bin": b"xyz", "top.txt": b"top"}

    target = tmp_path / "out"
    written = romfs.extract(parsed, target)
    assert sorted(path.name for path in written) == ["top.txt", "x.bin"]
    assert (target / "data" / "x.bin").read_bytes() == b"xyz"


def test_an_empty_directory_is_refused(tmp_path):
    with pytest.raises(ImageError, match="no files"):
        romfs.load_directory(tmp_path)


def test_single_file_tree_still_builds():
    parsed = romfs.RomFs.parse(romfs.build({"only.bin": b"1"}))
    assert parsed.files() == {"only.bin": b"1"}
    assert parsed.dir_count() == 0
