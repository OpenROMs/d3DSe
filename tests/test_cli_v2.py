from __future__ import annotations

import json

from d3dse import ncsd, romfs
from d3dse.cli import main

import builders

TREE = {"readme.txt": b"hello", "data/blob.bin": b"\x07" * 4000}


def _cart(tmp_path):
    path = tmp_path / "game.3ds"
    path.write_bytes(
        builders.build_ncsd(
            [
                builders.build_ncch(
                    no_crypto=True,
                    exefs_files={".code": b"\x01" * 0x40, "icon": builders.build_smdh()},
                    romfs=romfs.build(TREE),
                )
            ]
        )
    )
    return path


def _run(capsys, *argv):
    code = main([str(item) for item in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_info_json_prints_a_machine_readable_report(tmp_path, capsys):
    source = _cart(tmp_path)

    code, out, _err = _run(capsys, "info", source, "--json")

    report = json.loads(out)
    assert code == 0
    assert report["format"] == "NCSD"
    assert report["partitions"][0]["titleId"] == "000400000F700100"


def test_extract_writes_a_tree_the_user_can_edit(tmp_path, capsys):
    source = _cart(tmp_path)
    out = tmp_path / "parts"

    code, stdout, _err = _run(capsys, "extract", source, "-o", out)

    assert code == 0
    assert "result: ok" in stdout
    assert (out / "partition0" / "romfs" / "readme.txt").read_bytes() == b"hello"


def test_extract_then_rebuild_produces_a_bootable_layout(tmp_path, capsys):
    source = _cart(tmp_path)
    parts = tmp_path / "parts"
    _run(capsys, "extract", source, "-o", parts)
    (parts / "partition0" / "romfs" / "readme.txt").write_bytes(b"edited")
    target = tmp_path / "rebuilt.3ds"

    code, stdout, _err = _run(capsys, "rebuild", parts, "-o", target)

    assert code == 0
    assert "result: ok" in stdout
    assert target.stat().st_size > 0

    _run(capsys, "extract", target, "-o", tmp_path / "check")
    assert (tmp_path / "check" / "partition0" / "romfs" / "readme.txt").read_bytes() == b"edited"


def test_extract_refuses_to_overwrite_nothing_but_reports_encrypted_input(tmp_path, capsys):
    encrypted = tmp_path / "enc.3ds"
    encrypted.write_bytes(builders.build_ncsd([builders.build_ncch()]))

    code, _out, err = _run(capsys, "extract", encrypted, "-o", tmp_path / "parts")

    assert code == 1
    assert "decrypt" in err


def test_cci_to_cia_then_back_keeps_the_partition(tmp_path, capsys):
    source = _cart(tmp_path)
    keys = builders.write_keys(tmp_path / "aes_keys.txt")
    packed = tmp_path / "game.cia"
    back = tmp_path / "back.3ds"

    code, _out, _err = _run(capsys, "cci-to-cia", source, "-o", packed, "--keys", keys)
    assert code == 0
    assert packed.stat().st_size > 0

    code, stdout, _err = _run(capsys, "cia-to-cci", packed, "-o", back, "--keys", keys)
    assert code == 0
    assert "partition(s)" in stdout


def test_cci_to_cia_strip_update_drops_the_update_partition(tmp_path, capsys):
    cart = tmp_path / "cart.3ds"
    cart.write_bytes(
        builders.build_ncsd(
            [
                builders.build_ncch(title_id=0x000400000F700100, no_crypto=True),
                builders.build_ncch(title_id=0x0004000E0F700100, no_crypto=True),
            ]
        )
    )
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    code, stdout, _err = _run(
        capsys, "cci-to-cia", cart, "-o", tmp_path / "out.cia", "--keys", keys, "--strip-update"
    )

    assert code == 0
    assert "1 update partition(s) dropped" in stdout


def test_bundle_and_unbundle_round_trip(tmp_path, capsys):
    source = _cart(tmp_path)
    keys = builders.write_keys(tmp_path / "aes_keys.txt")
    cia = tmp_path / "update.cia"
    _run(capsys, "cci-to-cia", source, "-o", cia, "--keys", keys)
    packed = tmp_path / "game.bcci"

    code, stdout, _err = _run(capsys, "bundle", source, cia, "-o", packed, "--keys", keys)

    assert code == 0
    assert "main   : 000400000F700100" in stdout

    members = tmp_path / "members"
    code, stdout, _err = _run(capsys, "unbundle", packed, "-o", members)
    assert code == 0
    assert len(list(members.iterdir())) == 2


def test_trim_reports_when_there_is_nothing_to_do(tmp_path, capsys):
    source = _cart(tmp_path)

    code, stdout, _err = _run(capsys, "trim", source, "-o", tmp_path / "copy.3ds")

    assert code == 0
    assert "nothing to do" in stdout


def test_merge_seeds_writes_a_combined_database(tmp_path, capsys):
    first = tmp_path / "a.bin"
    second = tmp_path / "b.bin"
    first.write_bytes(builders.build_seeddb({0x000400000F700100: b"\x01" * 16}))
    second.write_bytes(builders.build_seeddb({0x000400000F700200: b"\x02" * 16}))

    code, stdout, _err = _run(capsys, "merge-seeds", first, second, "-o", tmp_path / "merged.bin")

    assert code == 0
    assert "2 seed(s)" in stdout
    assert (tmp_path / "merged.bin").stat().st_size == 0x10 + 2 * 0x20


def test_merge_seeds_explains_a_missing_file(tmp_path, capsys):
    code, _out, err = _run(capsys, "merge-seeds", tmp_path / "nope.bin", "-o", tmp_path / "x.bin")

    assert code == 1
    assert "does not exist" in err


def test_a_command_that_needs_keys_still_fails_without_them(tmp_path, capsys):
    source = tmp_path / "enc.3ds"
    source.write_bytes(builders.build_ncsd([builders.build_ncch()]))

    code, _out, err = _run(capsys, "decrypt", source, "--keys", tmp_path / "missing.txt")

    assert code == 1
    assert "no key file" in err


def test_info_works_without_any_key_file(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("D3DSE_KEYS", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "empty-home"))
    source = _cart(tmp_path)

    code, stdout, _err = _run(capsys, "info", source)

    assert code == 0
    assert "format : NCSD" in stdout


def test_overwriting_an_existing_output_needs_force(tmp_path, capsys):
    source = _cart(tmp_path)
    target = tmp_path / "out.cxi"
    target.write_bytes(b"keep me")

    code, _out, err = _run(capsys, "cia-to-cci", source, "-o", target)

    assert code == 1
    assert "already exists" in err


def test_cia_to_cci_trim_and_pad_flags_are_accepted(tmp_path, capsys):
    source = _cart(tmp_path)
    keys = builders.write_keys(tmp_path / "aes_keys.txt")
    packed = tmp_path / "game.cia"
    _run(capsys, "cci-to-cia", source, "-o", packed, "--keys", keys)

    plain = tmp_path / "plain.3ds"
    trimmed = tmp_path / "trimmed.3ds"
    padded = tmp_path / "padded.3ds"

    assert _run(capsys, "cia-to-cci", packed, "-o", plain, "--keys", keys)[0] == 0
    code, stdout, _err = _run(
        capsys, "cia-to-cci", packed, "-o", trimmed, "--keys", keys, "--trim"
    )
    assert code == 0
    assert "size   :" in stdout
    assert _run(
        capsys, "cia-to-cci", packed, "-o", padded, "--keys", keys, "--untrim"
    )[0] == 0

    # A freshly repacked cart is already tight, so neither flag changes the bytes.
    assert trimmed.read_bytes() == plain.read_bytes()
    assert padded.read_bytes() == plain.read_bytes()


def test_trim_then_untrim_round_trips_a_padded_cart(tmp_path, capsys):
    cart = tmp_path / "cart.3ds"
    cart.write_bytes(builders.pad_ncsd(builders.build_ncsd([builders.build_ncch(no_crypto=True)])))
    full_size = cart.stat().st_size

    code, stdout, _err = _run(capsys, "trim", cart)

    assert code == 0
    assert "size   :" in stdout
    trimmed_size = cart.stat().st_size
    header = ncsd.NcsdHeader.parse(cart.read_bytes()[:0x400])
    last_end = max(part.offset + part.size for part in header.partitions)
    assert trimmed_size == -(-last_end // 512) * 512
    assert trimmed_size < full_size

    code, stdout, _err = _run(capsys, "untrim", cart)

    assert code == 0
    assert cart.stat().st_size == full_size
    assert cart.read_bytes()[trimmed_size:] == b"\xFF" * (full_size - trimmed_size)
