from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from d3dse.keys import KeyMaterial, SeedDb  # noqa: E402

import builders  # noqa: E402


@pytest.fixture
def keys() -> KeyMaterial:
    """Key material built from the suite's synthetic keys."""
    return KeyMaterial.from_text(
        "\n".join(f"slot0x{slot:02X}KeyX = {value.hex()}" for slot, value in builders.TEST_KEYS.items())
        + f"\nfixedSystemKey = {builders.FIXED_SYSTEM_KEY.hex()}\n",
        source=Path("synthetic-keys.txt"),
    )


@pytest.fixture
def keys_without_common(keys: KeyMaterial) -> KeyMaterial:
    material = KeyMaterial(entries=dict(keys.entries), named=dict(keys.named), source=keys.source)
    material.entries.pop((0x3D, "x"), None)
    return material


@pytest.fixture
def seeddb() -> SeedDb:
    seed = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    return SeedDb.from_bytes(builders.build_seeddb({0x000400000F700100: seed}))


@pytest.fixture
def seed() -> bytes:
    return bytes.fromhex("00112233445566778899AABBCCDDEEFF")
