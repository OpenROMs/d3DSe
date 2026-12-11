from __future__ import annotations

import pytest

from d3dse.errors import ImageError
from d3dse.smdh import ENGLISH, HEADER_SIZE, ICON_OFFSET, Smdh

import builders


def test_reads_the_english_title_and_publisher():
    smdh = Smdh.parse(builders.build_smdh(short="Pokémon X", publisher="Nintendo"))

    assert smdh.title() == "Pokémon X"
    assert smdh.publisher() == "Nintendo"
    assert smdh.title(ENGLISH) == "Pokémon X"


def test_icon_payload_starts_where_the_spec_says():
    smdh = Smdh.parse(builders.build_smdh())

    assert len(smdh.icon) == HEADER_SIZE - ICON_OFFSET


def test_falls_back_to_the_first_language_that_has_text():
    smdh = Smdh.parse(builders.build_smdh(short="Korean Title", language=7))

    assert smdh.titles[ENGLISH].short == ""
    assert smdh.title() == "Korean Title"


def test_rejects_a_file_without_the_magic():
    with pytest.raises(ImageError, match="magic"):
        Smdh.parse(b"\x00" * 0x2040)


def test_rejects_a_truncated_file():
    with pytest.raises(ImageError, match="truncated"):
        Smdh.parse(b"SMDH" + bytes(0x100))


def test_icon_helper_returns_none_for_a_non_smdh_icon():
    assert Smdh.from_icon_file(b"\x44" * 0x100) is None


def test_report_is_plain_data():
    report = Smdh.parse(builders.build_smdh()).as_dict()

    assert report["titles"][ENGLISH]["short"] == "Test Game"
    assert report["iconBytes"] == HEADER_SIZE - ICON_OFFSET
