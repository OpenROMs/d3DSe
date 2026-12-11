from __future__ import annotations

import io
from hashlib import sha256

import pytest

from d3dse.errors import ImageError, MissingKeyError, SeedError
from d3dse.keys import KeyMaterial, SeedDb
from d3dse.ncch import NcchHeader, parse_exefs_table, process_ncch

import builders

METHODS = sorted(builders.SLOT_FOR_METHOD)


def _run(image: bytes, keys: KeyMaterial, mode: str, **kwargs) -> tuple[bytes, object]:
    stream = io.BytesIO(image)
    report = process_ncch(stream, 0, keys, mode=mode, **kwargs)
    return stream.getvalue(), report


@pytest.mark.parametrize("method", METHODS)
def test_decrypt_reproduces_the_plaintext_image(keys, method):
    encrypted = builders.build_ncch(crypto_method=method)
    expected = builders.build_ncch(crypto_method=method, no_crypto=True)
    decrypted, report = _run(encrypted, keys, "decrypt")
    assert decrypted == expected
    assert report.action == "decrypted"
    assert report.crypto_method == method


@pytest.mark.parametrize("method", METHODS)
def test_encrypt_restores_the_original_bytes(keys, method):
    original = builders.build_ncch(crypto_method=method)
    decrypted, _ = _run(original, keys, "decrypt")
    reencrypted, report = _run(decrypted, keys, "encrypt")
    assert reencrypted == original
    assert report.action == "encrypted"


def test_decrypt_clears_only_the_no_crypto_bit(keys):
    encrypted = builders.build_ncch(crypto_method=0x01)
    decrypted, _ = _run(encrypted, keys, "decrypt")
    before = NcchHeader.parse(encrypted[:0x200]).raw_flags
    after = NcchHeader.parse(decrypted[:0x200]).raw_flags
    assert after[7] & 0x04, "NoCrypto must be set"
    assert after[3] == before[3], "crypto method is preserved for re-encryption"
    assert after[0:3] == before[0:3] and after[4:7] == before[4:7]


def test_decrypting_twice_is_a_no_op(keys):
    decrypted, _ = _run(builders.build_ncch(), keys, "decrypt")
    again, report = _run(decrypted, keys, "decrypt")
    assert again == decrypted
    assert report.action == "skipped"
    assert report.reason == "already decrypted"


def test_encrypting_an_encrypted_image_is_a_no_op(keys):
    encrypted = builders.build_ncch()
    same, report = _run(encrypted, keys, "encrypt")
    assert same == encrypted
    assert report.action == "skipped"
    assert report.reason == "already encrypted"


def test_missing_key_names_the_slot_that_is_needed(keys):
    material = KeyMaterial(entries={(0x2C, "x"): builders.TEST_KEYS[0x2C]})
    with pytest.raises(MissingKeyError) as excinfo:
        _run(builders.build_ncch(crypto_method=0x01), material, "decrypt")
    assert "0x25" in str(excinfo.value)


def test_fixed_key_images_need_no_key_x():
    empty = KeyMaterial()
    encrypted = builders.build_ncch(fixed_key=True)
    decrypted, report = _run(encrypted, empty, "decrypt")
    assert report.action == "decrypted"
    assert decrypted == builders.build_ncch(fixed_key=True, no_crypto=True)


def test_system_titles_need_the_fixed_system_key():
    title_id = 0x0004013000001A02 | (0x10 << 32)
    encrypted = builders.build_ncch(title_id=title_id, fixed_key=True)
    with pytest.raises(MissingKeyError) as excinfo:
        _run(encrypted, KeyMaterial(), "decrypt")
    assert "fixedSystemKey" in str(excinfo.value)


def test_seed_titles_need_a_seeddb(keys, seed):
    title_id = 0x000400000F700100
    image = builders.build_ncch(
        uses_seed=True, seed_verify_value=builders.seed_verify(seed, title_id)
    )
    with pytest.raises(SeedError) as excinfo:
        _run(image, keys, "decrypt")
    assert "--seeddb" in str(excinfo.value)


def test_seed_titles_decrypt_with_the_right_seed(keys, seed):
    title_id = 0x000400000F700100
    seeddb = SeedDb.from_bytes(builders.build_seeddb({title_id: seed}))
    stored_key_y = bytes.fromhex("AABBCCDDEEFF00112233445566778899")
    seeded_key_y = sha256(stored_key_y + seed).digest()[:16]
    verify = builders.seed_verify(seed, title_id)

    # The image is encrypted under the seed-derived KeyY but keeps the original
    # one in its signature, exactly as a retail seed title does.
    encrypted = builders.build_ncch(
        uses_seed=True, seed_verify_value=verify, derive_key_y=seeded_key_y
    )
    expected = builders.build_ncch(uses_seed=True, seed_verify_value=verify, no_crypto=True)
    decrypted, report = _run(encrypted, keys, "decrypt", seeddb=seeddb)
    assert report.action == "decrypted"
    assert decrypted == expected


def test_unknown_seed_is_reported_clearly(keys):
    title_id = 0x000400000F700100
    empty = SeedDb.from_bytes(builders.build_seeddb({}))
    image = builders.build_ncch(uses_seed=True, seed_verify_value=b"\x01\x02\x03\x04")
    with pytest.raises(SeedError) as excinfo:
        _run(image, keys, "decrypt", seeddb=empty)
    assert "seeddb.bin" in str(excinfo.value)


def test_truncated_exefs_entry_is_rejected(keys):
    image = bytearray(builders.build_ncch())
    # Push the .code entry's size past the ExeFS region.
    header = NcchHeader.parse(bytes(image[:0x200]))
    stream = io.BytesIO(bytes(image))
    process_ncch(stream, 0, keys, mode="decrypt")
    data = bytearray(stream.getvalue())
    entry = header.exefs_offset + 12  # size field of the first ExeFS entry
    data[entry : entry + 4] = (0x2000).to_bytes(4, "little")
    with pytest.raises(ImageError) as excinfo:
        _run(bytes(data), keys, "encrypt")
    assert "past the end" in str(excinfo.value)


def test_exefs_table_parsing_skips_empty_slots():
    table = builders.exefs_table({".code": b"\x00" * 0x20, "banner": b"\x01" * 0x10})
    entries = parse_exefs_table(table)
    assert [entry.name for entry in entries] == [".code", "banner"]
    assert entries[0].offset == 0
    assert entries[1].offset == 0x20
