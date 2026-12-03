"""Zigbee key descriptor parsing, install code binding, MIC, replay and states.

The descriptor is a semicolon separated ``key=value`` list.  The transport key
must equal the install code derivation bound to the device IEEE address, the MIC
length follows the security level, and the frame counter must sit strictly above
the lowest accepted value and inside a closed window.  ``evaluate`` walks parse,
key, derive, mic, counter, state and settle in that order.
"""

from __future__ import annotations

import hashlib
import hmac

MAX_SEQ = 255
MAX_COUNTER = 2 ** 32 - 1
MIC_BYTES = {0: 0, 1: 4, 2: 8, 3: 16}
STATES = ("factory", "commissioning", "joined", "rotating", "revoked")
EVENTS = ("join", "transport", "rotate", "revoke")
TERMINAL = ("revoked",)
_TRANSITIONS = {
    ("factory", "join"): "commissioning",
    ("commissioning", "transport"): "joined",
    ("joined", "rotate"): "rotating",
    ("rotating", "rotate"): "joined",
    ("joined", "revoke"): "revoked",
    ("rotating", "revoke"): "revoked",
}
_NEED_STATE = {"transport": "commissioning"}
_HEX = set("0123456789abcdef")
_ERROR = "invalid zigbee key descriptor"


def normalize_key(text):
    """Return a lower case sixteen byte key in hex."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip().lower()
    if len(value) != 32 or not set(value) <= _HEX:
        raise ValueError(_ERROR)
    return value


def normalize_ieee(value):
    """Return a lower case eight byte IEEE address in hex."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if len(text) != 16 or not set(text) <= _HEX:
        raise ValueError(_ERROR)
    return text


def install_code_key(code, ieee):
    """Derive the link key from the install code and the device address."""
    if not isinstance(code, str):
        raise ValueError(_ERROR)
    raw = code.strip().lower()
    if len(raw) != 32 or not set(raw) <= _HEX:
        raise ValueError(_ERROR)
    address = normalize_ieee(ieee)
    payload = bytes.fromhex(raw) + bytes.fromhex(address)
    return hashlib.sha256(payload).hexdigest()[:32]


def mic_length(level):
    """Return the MIC length in bytes for a security level."""
    if isinstance(level, bool) or not isinstance(level, int):
        raise ValueError(_ERROR)
    if level not in MIC_BYTES:
        raise ValueError(_ERROR)
    return MIC_BYTES[level]


def check_mic(mic, level, material):
    """Return True when the MIC matches the material for that security level."""
    if not isinstance(material, str):
        raise ValueError(_ERROR)
    size = mic_length(level)
    if not isinstance(mic, str):
        raise ValueError(_ERROR)
    candidate = mic.strip().lower()
    if size == 0:
        return candidate == ""
    expected = hashlib.sha256(material.encode("ascii")).hexdigest()[: size * 2]
    if len(candidate) != size * 2 or not set(candidate) <= _HEX:
        return False
    return hmac.compare_digest(candidate, expected)


def frame_ok(counter, lowest, window):
    """Accept a counter strictly above the lowest value, inside the window."""
    for value in (counter, lowest, window):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
    if not 0 <= counter <= MAX_COUNTER or not 0 <= lowest <= MAX_COUNTER:
        raise ValueError(_ERROR)
    if not 1 <= window <= 65535:
        raise ValueError(_ERROR)
    if counter <= lowest:
        return False
    return counter - lowest <= window


def key_state(state, event):
    """Return the successor key state; revoked never moves again."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def parse_descriptor(text):
    """Parse the descriptor; duplicates, ranges and empty values are rejected."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for name in ("key", "code", "seq", "counter", "level", "mic"):
        if name not in fields:
            raise ValueError(_ERROR)
    if not fields["seq"].isdigit() or not 0 <= int(fields["seq"]) <= MAX_SEQ:
        raise ValueError(_ERROR)
    if not fields["counter"].isdigit():
        raise ValueError(_ERROR)
    counter = int(fields["counter"])
    if not 0 <= counter <= MAX_COUNTER:
        raise ValueError(_ERROR)
    if not fields["level"].isdigit():
        raise ValueError(_ERROR)
    level = int(fields["level"])
    if level not in MIC_BYTES:
        raise ValueError(_ERROR)
    key = fields["key"].strip().lower()
    code = fields["code"].strip().lower()
    if len(key) != 32 or not set(key) <= _HEX:
        raise ValueError(_ERROR)
    if len(code) != 32 or not set(code) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "key": key,
        "code": code,
        "seq": int(fields["seq"]),
        "counter": counter,
        "level": level,
        "mic": fields["mic"].strip().lower(),
        "fields": tuple(sorted(seen)),
    }


def evaluate(text, ctx):
    """Walk the seven ordered stages and return one atomic result."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "key": None,
        "mic_len": None,
        "counter": None,
        "state": None,
    }
    try:
        descriptor = parse_descriptor(text)
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "key"
    result["reason"] = "bad_key"
    try:
        key = normalize_key(descriptor["key"])
    except ValueError:
        return result
    result["key"] = key
    result["stage"] = "derive"
    result["reason"] = "unknown_device"
    try:
        expected = install_code_key(descriptor["code"], ctx["ieee"])
    except (ValueError, KeyError, TypeError):
        return result
    if not hmac.compare_digest(expected, key):
        return result
    result["stage"] = "mic"
    result["reason"] = "bad_mic"
    try:
        size = mic_length(descriptor["level"])
    except ValueError:
        return result
    result["mic_len"] = size
    material = "|".join(
        (key, str(descriptor["seq"]), str(descriptor["counter"]), str(descriptor["level"]))
    )
    try:
        good = check_mic(descriptor["mic"], descriptor["level"], material)
    except (ValueError, KeyError, TypeError):
        return result
    if not good:
        return result
    result["stage"] = "counter"
    result["reason"] = "replay"
    try:
        fresh = frame_ok(descriptor["counter"], ctx["lowest"], ctx["window"])
    except (ValueError, KeyError, TypeError):
        return result
    if not fresh:
        return result
    result["counter"] = descriptor["counter"]
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if event in _NEED_STATE and _NEED_STATE[event] != state:
        return result
    result["reason"] = "bad_transition"
    try:
        settled = key_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result