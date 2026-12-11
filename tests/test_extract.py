from __future__ import annotations

import io

import pytest

from d3dse import extract, romfs
from d3dse.errors import ImageError
from d3dse.ncch import NcchHeader, read_regions
from d3dse.ncsd import NcsdHeader

import builders

TREE = {"readme.txt": b"hello", "data/blob.bin": b"\x07" * 5000}


def _decrypted_cart() -> bytes:
    ncch = builders.build_ncch(no_crypto=True, romfs=romfs.build(TREE))
    return builders.build_ncsd([ncch])


def test_extract_writes_the_header_exheader_exefs_and_romfs(tmp_path):
    out = tmp_path / "parts"
    summary = extract.extract(io.BytesIO(_decrypted_cart()), out)

    part = out / "partition0"
    assert summary["format"] == "NCSD"
    assert (out / extract.NCSD_HEADER_FILE).is_file()
    assert (part / extract.HEADER_FILE).read_bytes()[0x100:0x104] == b"NCCH"
    assert (part / extract.EXHEADER_FILE).stat().st_size == 0x400
    assert (part / extract.EXEFS_DIR / ".code").is_file()
    assert (part / extract.ROMFS_DIR / "data" / "blob.bin").read_bytes() == TREE["data/blob.bin"]


def test_rebuild_reproduces_an_untouched_partition(tmp_path):
    original = _decrypted_cart()
    out = tmp_path / "parts"
    extract.extract(io.BytesIO(original), out)

    dst = io.BytesIO()
    summary = extract.rebuild(out, dst)
    rebuilt = dst.getvalue()

    assert summary["format"] == "NCSD"
    header = NcsdHeader.parse(rebuilt[:0x400])
    source = NcsdHeader.parse(original[:0x400])
    payload = rebuilt[
        header.partitions[0].offset : header.partitions[0].offset + header.partitions[0].size
    ]
    assert payload == original[
        source.partitions[0].offset : source.partitions[0].offset + source.partitions[0].size
    ]


def test_editing_a_romfs_file_changes_the_rebuilt_image(tmp_path):
    out = tmp_path / "parts"
    extract.extract(io.BytesIO(_decrypted_cart()), out)
    (out / "partition0" / extract.ROMFS_DIR / "readme.txt").write_bytes(b"changed!")

    dst = io.BytesIO()
    extract.rebuild(out, dst)
    rebuilt = dst.getvalue()

    header = NcsdHeader.parse(rebuilt[:0x400])
    regions = read_regions(io.BytesIO(rebuilt), header.partitions[0].offset)
    assert regions.romfs is not None
    files = romfs.RomFs.parse(regions.romfs).files()
    assert files["readme.txt"] == b"changed!"
    assert romfs.verify_hashes(regions.romfs) == []


def test_an_encrypted_image_is_refused(tmp_path):
    cart = builders.build_ncsd([builders.build_ncch()])

    with pytest.raises(ImageError, match="decrypt"):
        extract.extract(io.BytesIO(cart), tmp_path / "parts")


def test_extracting_a_single_partition(tmp_path):
    cart = builders.build_ncsd(
        [
            builders.build_ncch(title_id=0x000400000F700100, no_crypto=True),
            builders.build_ncch(title_id=0x000400000F701100, no_crypto=True),
        ]
    )

    summary = extract.extract(io.BytesIO(cart), tmp_path / "parts", partition=1)

    assert [part["titleId"] for part in summary["partitions"]] == ["000400000F701100"]
    assert (tmp_path / "parts" / "partition1" / extract.HEADER_FILE).is_file()
    assert not (tmp_path / "parts" / "partition0").exists()


def test_a_missing_partition_is_reported(tmp_path):
    with pytest.raises(ImageError, match="no partition 5"):
        extract.extract(io.BytesIO(_decrypted_cart()), tmp_path / "parts", partition=5)


def test_rebuild_refuses_a_directory_without_a_header(tmp_path):
    with pytest.raises(ImageError, match="header.bin"):
        extract.rebuild(tmp_path, io.BytesIO())


def test_a_standalone_ncch_round_trips(tmp_path):
    image = builders.build_ncch(no_crypto=True, romfs=romfs.build(TREE))
    out = tmp_path / "parts"
    extract.extract(io.BytesIO(image), out)

    dst = io.BytesIO()
    summary = extract.rebuild(out, dst)

    assert summary["format"] == "NCCH"
    rebuilt = dst.getvalue()
    assert NcchHeader.parse(rebuilt[:0x200]).content_size == len(rebuilt)
    assert read_regions(io.BytesIO(rebuilt)).romfs == read_regions(io.BytesIO(image)).romfs
