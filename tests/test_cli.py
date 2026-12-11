from __future__ import annotations

import pytest

from d3dse.cli import main

import builders


def _write(tmp_path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_decrypt_writes_the_default_output(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch()]))
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    assert main(["decrypt", str(source), "--keys", keys]) == 0

    out = capsys.readouterr()
    assert "result: ok" in out.out
    assert "partition 0: decrypted" in out.out
    produced = tmp_path / "game.decrypted.3ds"
    assert produced.read_bytes() == builders.build_ncsd(
        [builders.build_ncch(no_crypto=True)]
    )


def test_encrypt_restores_the_source_through_the_cli(tmp_path, capsys):
    original = builders.build_ncsd([builders.build_ncch(crypto_method=0x01)])
    source = _write(tmp_path, "game.3ds", original)
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    assert main(["decrypt", str(source), "--keys", keys]) == 0
    capsys.readouterr()
    decrypted = tmp_path / "game.decrypted.3ds"

    assert main(["encrypt", str(decrypted), "--keys", keys, "--in-place"]) == 0
    assert decrypted.read_bytes() == original


def test_in_place_rewrites_the_input(tmp_path, capsys):
    source = _write(tmp_path, "game.cxi", builders.build_ncch())
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    assert main(["decrypt", str(source), "--keys", keys, "--in-place"]) == 0
    assert source.read_bytes() == builders.build_ncch(no_crypto=True)
    assert not (tmp_path / "game.decrypted.cxi").exists()
    capsys.readouterr()


def test_refuses_to_overwrite_without_force(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch()]))
    keys = builders.write_keys(tmp_path / "aes_keys.txt")
    (tmp_path / "game.decrypted.3ds").write_bytes(b"existing")

    assert main(["decrypt", str(source), "--keys", keys]) == 1
    assert "already exists" in capsys.readouterr().err


def test_missing_key_file_is_explained(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch()]))

    assert main(["decrypt", str(source), "--keys", str(tmp_path / "nope.txt")]) == 1
    err = capsys.readouterr().err
    assert "~/.3ds/aes_keys.txt" in err
    assert "slot0x2CKeyX" in err


def test_missing_key_slot_is_explained(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch(crypto_method=0x01)]))
    keys = tmp_path / "aes_keys.txt"
    keys.write_text(f"slot0x2CKeyX = {builders.TEST_KEYS[0x2C].hex()}\n")

    assert main(["decrypt", str(source), "--keys", str(keys)]) == 1
    err = capsys.readouterr().err
    assert "0x25" in err
    assert not (tmp_path / "game.decrypted.3ds").exists(), "a failed run must not leave a half-written file"


def test_info_describes_the_image(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch()]))
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    assert main(["info", str(source), "--keys", keys]) == 0
    out = capsys.readouterr().out
    assert "format : NCSD" in out
    assert "partition 0" in out
    assert "crypto 0x00" in out


def test_nothing_to_do_leaves_no_output(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch(no_crypto=True)]))
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    assert main(["decrypt", str(source), "--keys", keys]) == 0
    out = capsys.readouterr().out
    assert "nothing to do" in out
    assert not (tmp_path / "game.decrypted.3ds").exists()


def test_quiet_only_prints_the_result(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch()]))
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    assert main(["decrypt", str(source), "--keys", keys, "--quiet"]) == 0
    out = capsys.readouterr().out
    assert "result: ok" in out
    assert "partition 0: ExeFS" not in out


def test_output_may_be_a_directory(tmp_path, capsys):
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch()]))
    keys = builders.write_keys(tmp_path / "aes_keys.txt")
    outdir = tmp_path / "out"
    outdir.mkdir()

    assert main(["decrypt", str(source), "--keys", keys, "-o", str(outdir)]) == 0
    assert (outdir / "game.decrypted.3ds").read_bytes() == builders.build_ncsd(
        [builders.build_ncch(no_crypto=True)]
    )
    capsys.readouterr()


def test_empty_option_values_are_ignored(tmp_path, capsys):
    """A plugin runner may substitute "" for an optional field, or omit it."""
    source = _write(tmp_path, "game.3ds", builders.build_ncsd([builders.build_ncch()]))
    keys = builders.write_keys(tmp_path / "aes_keys.txt")

    assert main(["decrypt", str(source), "--keys", keys, "--seeddb", "", "-o", ""]) == 0
    assert (tmp_path / "game.decrypted.3ds").exists()

    assert main(["decrypt", str(source), "--keys", keys, "--seeddb", "--in-place"]) == 0
    capsys.readouterr()
