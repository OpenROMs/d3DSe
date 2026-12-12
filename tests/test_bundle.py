from __future__ import annotations

import io

import pytest

from d3dse import bundle
from d3dse.cli import main
from d3dse.errors import ImageError

import builders


def _sources(tmp_path):
    base = tmp_path / "game.3ds"
    base.write_bytes(builders.build_ncsd([builders.build_ncch(no_crypto=True)]))
    update = tmp_path / "update.cia"
    update.write_bytes(b"update-cia" * 8)
    return [
        (base, "ncsd", 0x000400000F700100, "Test Game"),
        (update, "cia", 0x0004000E0F700100, "Test Game Update"),
    ]


def test_pack_writes_a_ustar_archive_with_metadata_first(tmp_path):
    out = io.BytesIO()
    summary = bundle.pack(out, _sources(tmp_path), bundler="d3DSe test")

    data = out.getvalue()
    assert data[257:262] == b"ustar"
    assert summary["mainfile"] == "000400000F700100 - Test Game.cci"
    assert bundle.is_bundle(io.BytesIO(data))


def test_metadata_records_the_bundler_and_the_main_file(tmp_path):
    out = io.BytesIO()
    bundle.pack(out, _sources(tmp_path), bundler="d3DSe test")

    metadata = bundle.read_metadata(io.BytesIO(out.getvalue()))

    assert metadata["bundler"] == b"d3DSe test"
    assert metadata["mainfile"] == b"000400000F700100 - Test Game.cci"
    assert metadata["date"].endswith(b"Z")


def test_entries_are_listed_in_order_and_classified(tmp_path):
    out = io.BytesIO()
    bundle.pack(out, _sources(tmp_path), bundler="d3DSe test")

    entries = bundle.list_entries(io.BytesIO(out.getvalue()))

    assert [entry.kind for entry in entries] == ["ncsd", "cia"]
    assert entries[0].is_base and not entries[1].is_base


def test_unpack_restores_each_member(tmp_path):
    out = io.BytesIO()
    sources = _sources(tmp_path)
    bundle.pack(out, sources, bundler="d3DSe test")

    target = tmp_path / "members"
    written = bundle.unpack(io.BytesIO(out.getvalue()), target)

    assert len(written) == 2
    assert written[0].read_bytes() == sources[0][0].read_bytes()
    assert not (target / "metadata").exists()


def test_names_carry_the_title_id_and_the_extension(tmp_path):
    assert bundle.member_name(0x000400000F700100, "Zelda", "ncsd") == "000400000F700100 - Zelda.cci"
    assert bundle.member_name(0x000400000F700100, "", "ncch") == "000400000F700100.cxi"
    assert bundle.member_name(0x000400000F700100, "DLC", "cia") == "000400000F700100 - DLC.cia"


def test_special_characters_in_titles_are_replaced():
    name = bundle.member_name(0x000400000F700100, 'a/b\\c:d*e?f"g<h>i|j', "ncsd")

    assert "/" not in name and "\\" not in name and ":" not in name
    assert name.endswith(".cci")


def test_very_long_titles_are_trimmed_to_a_legal_tar_name():
    name = bundle.member_name(0x000400000F700100, "x" * 400, "ncsd")

    assert len(name.encode()) <= bundle.MAX_NAME


def test_duplicate_names_get_a_counter(tmp_path):
    first = tmp_path / "one.3ds"
    second = tmp_path / "two.3ds"
    first.write_bytes(b"a")
    second.write_bytes(b"b")

    out = io.BytesIO()
    summary = bundle.pack(
        out,
        [(first, "ncsd", 0x000400000F700100, "Same"), (second, "ncsd", 0x000400000F700100, "Same")],
        bundler="d3DSe test",
    )

    assert summary["members"] == [
        "000400000F700100 - Same.cci",
        "000400000F700100 - Same (1).cci",
    ]


def test_a_plain_image_is_not_a_bundle():
    image = builders.build_ncsd([builders.build_ncch(no_crypto=True)])

    assert bundle.is_bundle(io.BytesIO(image)) is False


def test_metadata_round_trips_through_the_binary_form():
    items = {"mainfile": b"a.cci", "bundler": b"d3DSe 2.0.0", "date": b"2026-01-01T00:00:00Z"}

    assert bundle.decode_metadata(bundle.encode_metadata(items)) == items


def test_an_unknown_metadata_version_is_refused():
    with pytest.raises(ImageError, match="version"):
        bundle.decode_metadata(b"\x09\x00\x00\x00\x00")


def test_packing_nothing_is_refused():
    with pytest.raises(ImageError, match="at least one"):
        bundle.pack(io.BytesIO(), [], bundler="d3DSe test")


def test_unpacking_a_file_with_no_members_is_refused(tmp_path):
    out = io.BytesIO()
    bundle.pack(out, _sources(tmp_path)[:1], bundler="d3DSe test")
    data = out.getvalue()
    # Drop the payload member but keep a valid archive: rebuild with metadata only.
    metadata = bundle.encode_metadata({"mainfile": b"none.cci"})
    import tarfile

    empty = io.BytesIO()
    with tarfile.open(fileobj=empty, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        info = tarfile.TarInfo("metadata")
        info.size = len(metadata)
        archive.addfile(info, io.BytesIO(metadata))

    with pytest.raises(ImageError, match="no files"):
        bundle.unpack(io.BytesIO(empty.getvalue()), tmp_path / "out")
    assert data  # the original archive stays untouched


def test_bundle_cli_ignores_empty_optional_members(tmp_path, capsys):
    base = tmp_path / "base.3ds"
    base.write_bytes(builders.build_ncsd([builders.build_ncch(no_crypto=True)]))
    target = tmp_path / "out.bcci"

    # The OpenROM runner passes an empty token for a picker the user left blank.
    code = main(["bundle", str(base), "", "-o", str(target)])
    captured = capsys.readouterr()

    assert code == 0, captured.err
    assert target.stat().st_size > 0
