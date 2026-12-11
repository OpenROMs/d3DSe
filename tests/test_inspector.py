from __future__ import annotations

import io
import json

import pytest

from d3dse import bundle, inspector, romfs
from d3dse.errors import ImageError

import builders

TREE = {"a.txt": b"hello"}


def _keys(tmp_path):
    from d3dse.keys import KeyMaterial

    return KeyMaterial.load(builders.write_keys(tmp_path / "aes_keys.txt"))


def _ncch(**kwargs) -> bytes:
    files = {".code": b"\x01" * 0x40, "icon": builders.build_smdh(short="Test Game")}
    return builders.build_ncch(no_crypto=True, exefs_files=files, romfs=romfs.build(TREE), **kwargs)


def test_a_decrypted_cart_reports_titles_exefs_and_romfs():
    report = inspector.inspect(io.BytesIO(builders.build_ncsd([_ncch()])))

    assert report["format"] == "NCSD"
    partition = report["partitions"][0]
    assert partition["titleId"] == "000400000F700100"
    assert partition["encrypted"] is False
    assert {item["name"] for item in partition["exefs"]["files"]} == {".code", "icon"}
    assert partition["romfs"]["files"] == 1
    assert partition["romfs"]["hashes"] == "ok"
    assert report["title"] == "Test Game"
    assert report["publisher"] == "OpenROMs"


def test_an_encrypted_image_is_described_but_not_read():
    report = inspector.inspect(io.BytesIO(builders.build_ncsd([builders.build_ncch()])))

    partition = report["partitions"][0]
    assert partition["encrypted"] is True
    assert partition["cryptoMethod"] == 0x00
    assert "decrypt" in partition["note"]
    assert "files" not in partition["exefs"]


def test_a_standalone_ncch_is_described():
    report = inspector.inspect(io.BytesIO(_ncch()))

    assert report["format"] == "NCCH"
    assert report["titleId"] == "000400000F700100"


def test_a_cia_is_described(tmp_path):
    source = builders.build_cia([builders.build_ncch()], title_id=0x000400000F700100)

    report = inspector.inspect(io.BytesIO(source), keys=_keys(tmp_path))

    assert report["format"] == "CIA"
    assert report["titleId"] == "000400000F700100"
    assert len(report["contents"]) == 1
    assert report["contentLayer"] == "encrypted"
    assert report["titleKey"] == "wrapped"


def test_a_bundle_is_described(tmp_path):
    base = tmp_path / "game.3ds"
    base.write_bytes(builders.build_ncsd([_ncch()]))
    out = io.BytesIO()
    bundle.pack(out, [(base, "ncsd", 0x000400000F700100, "Test Game")], bundler="d3DSe test")

    report = inspector.inspect(io.BytesIO(out.getvalue()))

    assert report["format"] == "BUNDLE"
    assert report["bundle"]["mainfile"] == "000400000F700100 - Test Game.cci"
    assert len(report["bundle"]["members"]) == 1


def test_the_report_is_json_serialisable():
    report = inspector.inspect(io.BytesIO(builders.build_ncsd([_ncch()])))

    text = json.dumps(report)

    assert "000400000F700100" in text


def test_render_keeps_the_lines_the_old_info_printed():
    lines = inspector.render(inspector.inspect(io.BytesIO(builders.build_ncsd([builders.build_ncch()]))))

    assert lines[0] == "format : NCSD"
    assert any(line.startswith("  partition 0:") and "crypto 0x00" in line for line in lines)


def test_a_romfs_that_is_not_really_a_romfs_is_reported_not_raised():
    report = inspector.inspect(io.BytesIO(builders.build_ncsd([builders.build_ncch(no_crypto=True)])))

    romfs_detail = report["partitions"][0]["romfs"]
    assert "error" in romfs_detail
    assert report["warnings"] == []


def test_something_that_is_not_a_3ds_image_is_refused():
    with pytest.raises(ImageError, match="not a 3DS image"):
        inspector.inspect(io.BytesIO(b"\x00" * 0x400))
