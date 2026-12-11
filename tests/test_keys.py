from __future__ import annotations

from pathlib import Path

import pytest

from d3dse.errors import KeyFileError, MissingKeyError
from d3dse.keys import KeyMaterial, SeedDb

import builders

GOOD = "0123456789ABCDEF0123456789ABCDEF"


def test_accepts_the_common_spellings():
    material = KeyMaterial.from_text(
        f"slot0x2CKeyX = {GOOD}\n"
        f"keyX_25 = {GOOD}\n"
        f"keyx 0x18 = {GOOD}\n"
        f"SLOT0x1BKEYX={GOOD}\n"
        f"slot0x3DKeyY: {GOOD}\n"
        f"fixedSystemKey = {GOOD}\n"
    )
    assert material.key_x(0x2C) == bytes.fromhex(GOOD)
    assert material.key_x(0x25) == bytes.fromhex(GOOD)
    assert material.key_x(0x18) == bytes.fromhex(GOOD)
    assert material.key_x(0x1B) == bytes.fromhex(GOOD)
    assert material.key_y(0x3D) == bytes.fromhex(GOOD)
    assert material.require_named("fixedSystemKey", "test") == bytes.fromhex(GOOD)


def test_ignores_comments_and_reports_unknown_lines():
    material = KeyMaterial.from_text(
        f"# a comment\n\nslot0x2CKeyX = {GOOD}\nthis is not a key\n"
    )
    assert material.warnings == ["line 4: not understood: this is not a key"]


def test_rejects_a_file_with_no_keys():
    with pytest.raises(KeyFileError) as excinfo:
        KeyMaterial.from_text("# nothing here\n")
    assert "no usable keys" in str(excinfo.value)


def test_missing_file_explains_where_to_put_keys(tmp_path):
    with pytest.raises(KeyFileError) as excinfo:
        KeyMaterial.load(tmp_path / "nope.txt")
    message = str(excinfo.value)
    assert "~/.3ds/aes_keys.txt" in message
    assert "--keys" in message
    assert "slot0x2CKeyX" in message


def test_missing_slot_names_the_slot_and_the_fix():
    material = KeyMaterial.from_text(f"slot0x2CKeyX = {GOOD}\n")
    with pytest.raises(MissingKeyError) as excinfo:
        material.require_x(0x25, "7.x crypto")
    message = str(excinfo.value)
    assert "0x25" in message
    assert "slot0x25KeyX" in message


def test_load_reads_from_disk(tmp_path):
    path = tmp_path / "aes_keys.txt"
    path.write_text(f"slot0x2CKeyX = {GOOD}\n")
    material = KeyMaterial.load(path)
    assert material.source == path
    assert "0x2C" in material.describe()


def test_seeddb_parses_entries():
    seeds = {
        0x000400000F700100: bytes.fromhex("00112233445566778899AABBCCDDEEFF"),
        0x000400000F700200: bytes.fromhex("FFEEDDCCBBAA99887766554433221100"),
    }
    db = SeedDb.from_bytes(builders.build_seeddb(seeds))
    assert db.seeds == seeds


def test_seeddb_rejects_truncated_files():
    with pytest.raises(KeyFileError) as excinfo:
        SeedDb.from_bytes((5).to_bytes(4, "little") + bytes(0x0C))
    assert "truncated" in str(excinfo.value)


def test_seed_lookup_verifies_the_hash():
    seed = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    title_id = 0x000400000F700100
    db = SeedDb.from_bytes(builders.build_seeddb({title_id: seed}))
    verify = builders.seed_verify(seed, title_id)
    assert db.seed_for(verify, title_id) == seed
    with pytest.raises(KeyError):
        db.seed_for(b"\xde\xad\xbe\xef", title_id)


def test_seed_lookup_falls_back_to_scanning():
    seed = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    title_id = 0x000400000F700100
    # Stored under a different title id, but the hash still matches.
    db = SeedDb.from_bytes(builders.build_seeddb({0x000400000FFFFFFF: seed}))
    assert db.seed_for(builders.seed_verify(seed, title_id), title_id) == seed
