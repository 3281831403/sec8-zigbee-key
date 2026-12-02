"""Public smoke tests for Zigbee key descriptor handling."""

from __future__ import annotations

import hashlib

import pytest

from zigbee_key import (
    check_mic,
    evaluate,
    frame_ok,
    install_code_key,
    key_state,
    mic_length,
    normalize_key,
    parse_descriptor,
)

CODE = "00112233445566778899aabbccddeeff"
IEEE = "00124b0001abcdef"
CTX = {"ieee": IEEE, "lowest": 50, "window": 100, "state": "commissioning", "event": "transport"}


def key_for(code=CODE, ieee=IEEE):
    return hashlib.sha256(bytes.fromhex(code) + bytes.fromhex(ieee)).hexdigest()[:32]


def material(key, seq, counter, level):
    return "|".join((key, str(seq), str(counter), str(level)))


def mic_for(key, seq, counter, level):
    size = {0: 0, 1: 4, 2: 8, 3: 16}[level]
    return hashlib.sha256(material(key, seq, counter, level).encode("ascii")).hexdigest()[: size * 2]


def desc(key=None, code=CODE, seq=1, counter=100, level=3, mic=None):
    if key is None:
        key = key_for(code)
    if mic is None:
        mic = mic_for(key, seq, counter, level)
    return "; ".join([
        "key=" + key,
        "code=" + code,
        "seq=" + str(seq),
        "counter=" + str(counter),
        "level=" + str(level),
        "mic=" + mic,
    ])


def test_descriptor_fields_and_ranges() -> None:
    parsed = parse_descriptor(desc())
    assert parsed["seq"] == 1
    assert parsed["counter"] == 100
    assert parsed["level"] == 3
    with pytest.raises(ValueError):
        parse_descriptor(desc() + "; seq=2")
    with pytest.raises(ValueError):
        parse_descriptor(desc(seq=256))
    with pytest.raises(ValueError):
        parse_descriptor(desc(level=4, mic="00" * 16))
    with pytest.raises(ValueError):
        parse_descriptor(desc(counter=2 ** 32))
    with pytest.raises(ValueError):
        parse_descriptor("key=00; code=00; seq=1")


def test_key_must_be_sixteen_bytes_lower_case() -> None:
    assert normalize_key("AABBCCDDEEFF00112233445566778899") == "aabbccddeeff00112233445566778899"
    assert normalize_key("00112233445566778899aabbccddeeff") == "00112233445566778899aabbccddeeff"
    for bad in ("00112233", "00" * 15, "00" * 17, "zz112233445566778899aabbccddeeff"):
        with pytest.raises(ValueError):
            normalize_key(bad)


def test_install_code_and_mic() -> None:
    bound = install_code_key(CODE, IEEE)
    assert bound == key_for()
    assert install_code_key(CODE, "00124b0001abcdee") != bound
    assert len(bound) == 32
    with pytest.raises(ValueError):
        install_code_key(CODE[:-2], IEEE)
    with pytest.raises(ValueError):
        install_code_key(CODE, "00124b0001abcde")
    assert mic_length(0) == 0
    assert mic_length(1) == 4
    assert mic_length(2) == 8
    assert mic_length(3) == 16
    with pytest.raises(ValueError):
        mic_length(4)
    key = key_for()
    expected = mic_for(key, 1, 100, 3)
    assert check_mic(expected, 3, material(key, 1, 100, 3)) is True
    assert check_mic(expected.upper(), 3, material(key, 1, 100, 3)) is True
    flipped = expected[:-1] + ("0" if expected[-1] != "0" else "1")
    assert check_mic(flipped, 3, material(key, 1, 100, 3)) is False
    assert check_mic(expected, 1, material(key, 1, 100, 3)) is False
    assert check_mic("", 0, material(key, 1, 100, 0)) is True


def test_frame_counter_window() -> None:
    assert frame_ok(51, 50, 100) is True
    assert frame_ok(50, 50, 100) is False
    assert frame_ok(150, 50, 100) is True
    assert frame_ok(151, 50, 100) is False
    assert frame_ok(49, 50, 100) is False
    with pytest.raises(ValueError):
        frame_ok(1, 0, 0)
    with pytest.raises(ValueError):
        frame_ok(-1, 0, 100)


def test_key_states_and_full_pipeline() -> None:
    assert key_state("factory", "join") == "commissioning"
    assert key_state("commissioning", "transport") == "joined"
    assert key_state("joined", "rotate") == "rotating"
    assert key_state("rotating", "rotate") == "joined"
    assert key_state("rotating", "revoke") == "revoked"
    with pytest.raises(ValueError):
        key_state("revoked", "rotate")
    with pytest.raises(ValueError):
        key_state("joined", "transport")
    key = key_for()
    assert evaluate(desc(), CTX) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "key": key,
        "mic_len": 16,
        "counter": 100,
        "state": "joined",
    }
    replay = evaluate(desc(), dict(CTX, lowest=100))
    assert (replay["stage"], replay["reason"], replay["state"]) == ("counter", "replay", "commissioning")
    unknown = evaluate(desc(key="00" * 16), CTX)
    assert (unknown["stage"], unknown["reason"], unknown["key"]) == ("derive", "unknown_device", "00" * 16)
    bad = evaluate(desc(mic="00" * 16), CTX)
    assert (bad["stage"], bad["reason"], bad["mic_len"], bad["state"]) == ("mic", "bad_mic", 16, "commissioning")