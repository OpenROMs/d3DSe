from __future__ import annotations

import pytest

from d3dse.errors import KeyFileError
from d3dse.keys import SeedDb

import builders

SEED_A = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
SEED_B = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")


def test_serialising_round_trips():
    original = SeedDb.from_bytes(builders.build_seeddb({0x000400000F700100: SEED_A}))

    restored = SeedDb.from_bytes(original.to_bytes())

    assert restored.seeds == original.seeds


def test_merge_keeps_every_title():
    first = SeedDb({0x000400000F700100: SEED_A})
    second = SeedDb({0x000400000F700200: SEED_B})

    merged = first.merged_with(second)

    assert merged.seeds == {0x000400000F700100: SEED_A, 0x000400000F700200: SEED_B}


def test_merge_prefers_the_later_database():
    first = SeedDb({0x000400000F700100: SEED_A})
    second = SeedDb({0x000400000F700100: SEED_B})

    assert first.merged_with(second).seeds[0x000400000F700100] == SEED_B


def test_entries_are_written_in_title_id_order():
    merged = SeedDb({0x000400000F700200: SEED_B, 0x000400000F700100: SEED_A})

    data = merged.to_bytes()

    assert int.from_bytes(data[0:4], "little") == 2
    assert int.from_bytes(data[0x10:0x18], "little") == 0x000400000F700100
    assert int.from_bytes(data[0x30:0x38], "little") == 0x000400000F700200


def test_a_truncated_database_is_refused():
    data = builders.build_seeddb({0x000400000F700100: SEED_A})[:-0x10]

    with pytest.raises(KeyFileError, match="truncated"):
        SeedDb.from_bytes(data)


def test_an_empty_database_serialises_to_its_header():
    assert SeedDb().to_bytes() == bytes(0x10)
