from __future__ import annotations

import io

import pytest

from d3dse import cia, convert, ncsd
from d3dse.errors import ImageError, MissingKeyError

import builders


def _keys(tmp_path, *, include_common: bool = True):
    from d3dse.keys import KeyMaterial

    path = builders.write_keys(tmp_path / "aes_keys.txt", include_common=include_common)
    return KeyMaterial.load(path)


def test_cia_to_cci_turns_each_content_into_a_partition(tmp_path):
    keys = _keys(tmp_path)
    main = builders.build_ncch(title_id=0x000400000F700100)
    manual = builders.build_ncch(title_id=0x000400000F701100)
    source = builders.build_cia([main, manual], title_id=0x000400000F700100)

    dst = io.BytesIO()
    summary = convert.cia_to_cci(io.BytesIO(source), keys, dst)
    image = dst.getvalue()
    header = ncsd.NcsdHeader.parse(image[:0x400])

    assert summary["partitions"] == 2
    assert len(header.partitions) == 2
    assert header.partitions[0].partition_id == 0x000400000F700100
    assert header.partitions[1].partition_id == 0x000400000F701100
    first = image[header.partitions[0].offset : header.partitions[0].offset + header.partitions[0].size]
    assert first == main, "the CBC layer must be peeled off, the NCCH layer kept"


def test_cia_to_cci_reports_a_missing_common_key(tmp_path):
    keys = _keys(tmp_path, include_common=False)
    source = builders.build_cia([builders.build_ncch()])

    with pytest.raises(MissingKeyError, match="0x3D"):
        convert.cia_to_cci(io.BytesIO(source), keys, io.BytesIO())


def test_cci_to_cia_round_trips_the_partition_payload(tmp_path):
    keys = _keys(tmp_path)
    original = builders.build_ncsd([builders.build_ncch(no_crypto=True)])

    packed = io.BytesIO()
    summary = convert.cci_to_cia(io.BytesIO(original), keys, packed)
    assert summary["contents"] == 1
    assert summary["encrypted"] is True

    parsed = cia.parse_cia(io.BytesIO(packed.getvalue()), keys)
    assert parsed.title_id == 0x000400000F700100
    assert parsed.contents[0].size == len(original) - 0x4000

    back = io.BytesIO()
    convert.cia_to_cci(io.BytesIO(packed.getvalue()), keys, back)
    rebuilt = back.getvalue()
    header = ncsd.NcsdHeader.parse(rebuilt[:0x400])
    payload = rebuilt[header.partitions[0].offset : header.partitions[0].offset + header.partitions[0].size]
    assert payload == original[0x4000 : 0x4000 + len(payload)]


def test_cci_to_cia_without_a_common_key_stores_plain_contents(tmp_path):
    keys = _keys(tmp_path, include_common=False)
    original = builders.build_ncsd([builders.build_ncch(no_crypto=True)])

    packed = io.BytesIO()
    summary = convert.cci_to_cia(io.BytesIO(original), keys, packed)

    assert summary["encrypted"] is False
    parsed = cia.parse_cia(io.BytesIO(packed.getvalue()), keys)
    assert parsed.encrypted is False
    assert parsed.title_key is None


def test_strip_update_leaves_the_update_partition_out(tmp_path):
    keys = _keys(tmp_path)
    game = builders.build_ncch(title_id=0x000400000F700100, no_crypto=True)
    update = builders.build_ncch(title_id=0x0004000E0F700100, no_crypto=True)
    cart = builders.build_ncsd([game, update])

    dst = io.BytesIO()
    summary = convert.cci_to_cia(io.BytesIO(cart), keys, dst, strip_update=True)

    assert summary["contents"] == 1
    assert summary["dropped"] == 1


def test_a_partition_that_is_not_an_ncch_is_refused(tmp_path):
    keys = _keys(tmp_path)
    cart = bytearray(builders.build_ncsd([builders.build_ncch(no_crypto=True)]))
    cart[0x4100:0x4104] = b"JUNK"

    with pytest.raises(ImageError, match="NCCH"):
        convert.cci_to_cia(io.BytesIO(bytes(cart)), keys, io.BytesIO())


def test_an_encrypted_ncch_can_still_go_into_a_cia(tmp_path):
    """A CIA content is normally an encrypted NCCH; only the CBC layer is ours."""
    keys = _keys(tmp_path)
    cart = builders.build_ncsd([builders.build_ncch()])

    dst = io.BytesIO()
    summary = convert.cci_to_cia(io.BytesIO(cart), keys, dst)

    assert summary["contents"] == 1
    parsed = cia.parse_cia(io.BytesIO(dst.getvalue()), keys)
    assert parsed.encrypted is True


def test_the_derived_title_key_is_stable_and_title_specific():
    first = convert.derive_title_key(0x000400000F700100)
    again = convert.derive_title_key(0x000400000F700100)
    other = convert.derive_title_key(0x000400000F700200)

    assert first == again
    assert first != other
    assert len(first) == 16


def test_a_cia_with_several_contents_converts_back_to_the_same_layout(tmp_path):
    keys = _keys(tmp_path)
    main = builders.build_ncch(title_id=0x000400000F700100, no_crypto=True)
    manual = builders.build_ncch(title_id=0x000400000F701100, no_crypto=True)
    cart = builders.build_ncsd([main, manual])

    packed = io.BytesIO()
    convert.cci_to_cia(io.BytesIO(cart), keys, packed)
    back = io.BytesIO()
    convert.cia_to_cci(io.BytesIO(packed.getvalue()), keys, back)

    header = ncsd.NcsdHeader.parse(back.getvalue()[:0x400])
    assert len(header.partitions) == 2
    second = header.partitions[1]
    payload = back.getvalue()[second.offset : second.offset + second.size]
    assert payload == manual
