from __future__ import annotations

import pytest

from d3dse.crypto import (
    HARDWARE_CONSTANT,
    cbc_content,
    cbc_title_key,
    cbc_title_key_encrypt,
    ctr_stream,
    rol,
    scramble,
)

import builders


def test_rol_wraps_inside_128_bits():
    assert rol(1, 2) == 4
    assert rol(1 << 127, 1) == 1
    assert rol(0, 87) == 0


def test_scramble_matches_the_documented_formula():
    # Same expression the format documents: rol((rol(KeyX, 2) ^ KeyY) + C, 87).
    key_x = builders.TEST_KEYS[0x2C]
    key_y = bytes.fromhex("AABBCCDDEEFF00112233445566778899")
    assert scramble(key_x, key_y) == builders.scramble(key_x, key_y)


def test_scramble_rejects_wrong_sizes():
    with pytest.raises(ValueError):
        scramble(b"\x00" * 15, bytes(16))
    with pytest.raises(ValueError):
        scramble(bytes(16), bytes(16), HARDWARE_CONSTANT[:8])


@pytest.mark.parametrize("method", sorted(builders.SLOT_FOR_METHOD))
def test_ctr_stream_matches_the_reference_counter(method):
    key = builders.scramble(builders.TEST_KEYS[builders.SLOT_FOR_METHOD[method]], bytes(16))
    title_id = 0x000400000F700100
    payload = bytes(range(256)) * 3
    expected = builders.ctr(payload, key, title_id, 2)
    assert ctr_stream(key, title_id, 2).encrypt(payload) == expected


def test_ctr_stream_offset_is_in_blocks():
    key = bytes(range(16))
    title_id = 0x1122334455667788
    payload = bytes(64)
    whole = ctr_stream(key, title_id, 2).encrypt(payload)
    tail = ctr_stream(key, title_id, 2, byte_offset=0x30).encrypt(payload[0x30:])
    assert tail == whole[0x30:]


def test_cbc_title_key_round_trip():
    common = builders.TEST_KEYS[0x3D]
    title_id = 0x000400000F700100
    title_key = bytes.fromhex("606162636465666768696A6B6C6D6E6F")
    wrapped = cbc_title_key_encrypt(common, title_id, title_key)
    assert cbc_title_key(common, title_id, wrapped) == title_key


def test_cbc_content_uses_the_index_as_iv():
    title_key = bytes(range(16))
    payload = bytes(0x40)
    index_zero = cbc_content(title_key, 0, payload, encrypt=True)
    index_one = cbc_content(title_key, 1, payload, encrypt=True)
    assert index_zero != index_one
    assert cbc_content(title_key, 0, index_zero) == payload
