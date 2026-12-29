#!/usr/bin/env python3
"""Writes weak_key.v1.json, beside this file (stdlib only, deterministic).

The offline generator of the forged signatures
(docs/proposals/recovery-hybrid-key.md, sections 2 and 8): no crate of the
build has SHAKE256, so no test forges one.

Run: python3 -I tests/conformance/fixtures/_recovery/gen_weak_key.py
With --check it writes nothing and fails if the committed file differs.

A signature with z = 0 and h = 0 verifies when c * t1 * 2^13 has HighBits 0,
which holds for every challenge c when every t1 coefficient is 0 or 1023
(1023 * 2^13 = q - 1, so the product's coefficients are at most tau = 60 in
size). Then c~ = SHAKE256(mu || w1Encode(0), 64), mu = SHAKE256(tr || M', 64),
tr = SHAKE256(pk, 64), and M' = 0x00 0x00 || message (pure ML-DSA, empty
context).
"""

import hashlib
import json
import pathlib
import sys

GAMMA1 = 1 << 19
Z_POLYS, W1_BYTES, HINT_BYTES = 7, 1024, 75 + 8
SIGNATURE_LENGTH = 4627
MESSAGE = b"skyoauth weak_key.v1.json forged message"
WEAK = (0, 1, 1022, 1023)


def shake(data, length):
    return hashlib.shake_256(data).digest(length)


def pack(values, bits):
    """FIPS 204 SimpleBitPack: little-endian, `bits` bits a value."""
    total = 0
    for index, value in enumerate(values):
        total |= value << (bits * index)
    return total.to_bytes(len(values) * bits // 8, "little")


def public_key(name, t1):
    rho = hashlib.sha256(b"skyoauth weak_key.v1.json rho " + name.encode()).digest()
    return rho + pack(t1, 10)


def forge(pk):
    mu = shake(shake(pk, 64) + b"\x00\x00" + MESSAGE, 64)
    challenge = shake(mu + bytes(W1_BYTES), 64)
    # BitPack(z, gamma1 - 1, gamma1) stores gamma1 - z, in 20 bits.
    z = pack([GAMMA1] * 256, 20) * Z_POLYS
    signature = challenge + z + bytes(HINT_BYTES)
    assert len(signature) == SIGNATURE_LENGTH
    return signature


def mixed(strong_count, strong_values, weak_values):
    """2048 coefficients, `strong_count` of them outside WEAK."""
    return [
        strong_values[i % len(strong_values)] if i < strong_count else weak_values[i % len(weak_values)]
        for i in range(2048)
    ]


def keys():
    selector = shake(b"skyoauth weak_key.v1.json selector", 256)
    forgeable = [
        ("t1_all_zero", "every t1 byte 0x00", [0] * 2048),
        ("t1_all_ones_bytes", "every t1 byte 0xff: every coefficient 1023", [1023] * 2048),
        ("t1_alternating_0_1023", "coefficients 0 and 1023 in turn", [0, 1023] * 1024),
        (
            "t1_mixed_0_1023",
            "coefficients 0 and 1023 in an irregular pattern",
            [1023 * ((selector[i // 8] >> (i % 8)) & 1) for i in range(2048)],
        ),
    ]
    guard_only = [
        ("strong_1024", "exactly 1024 coefficients (2 and 1021) outside the set; accepted", mixed(1024, (2, 1021), WEAK)),
        ("strong_1023", "1023 coefficients (2 and 1021) outside the set", mixed(1023, (2, 1021), WEAK)),
        ("all_in_set", "every coefficient one of 0, 1, 1022, 1023", mixed(0, (2,), WEAK)),
        ("all_2", "every coefficient 2, the least one outside the set; accepted", [2] * 2048),
        ("all_1021", "every coefficient 1021, the greatest one outside the set; accepted", [1021] * 2048),
    ]
    for name, description, t1 in forgeable + guard_only:
        pk = public_key(name, t1)
        strong = sum(value not in WEAK for value in t1)
        case = {
            "case": name,
            "description": description,
            "mldsa87_public_key": pk.hex(),
            "strong_coefficients": strong,
            "expected": "valid" if strong >= 1024 else "weak_key",
        }
        if all(value in (0, 1023) for value in t1):
            case["forged_signature"] = forge(pk).hex()
        yield case


def document():
    return {
        "fixture_version": 1,
        "kind": "recovery_weak_key",
        "description": (
            "The weak-key guard of the pair's ML-DSA-87 half (docs/proposals/recovery-hybrid-key.md, "
            "sections 2 and 8). Written by gen_weak_key.py beside this file; do not edit by hand. "
            "All values are lowercase hexadecimal. A reader puts mldsa87_public_key at bytes 4..2596 of "
            "a valid public encoding (pair_key.v1.json, keys.a) and expects from_bytes to give expected "
            "(valid, or the WeakKey refusal). A case with forged_signature also has a signature of "
            "message (pure ML-DSA-87, empty context) that the aws-lc-rs provider alone accepts under "
            "that key, which is why the guard exists; each is bound to its own key."
        ),
        "message": MESSAGE.hex(),
        "minimum_strong_coefficients": 1024,
        "cases": list(keys()),
    }


def main():
    path = pathlib.Path(__file__).with_name("weak_key.v1.json")
    text = json.dumps(document(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if path.read_text(encoding="ascii") != text:
            sys.exit("weak_key.v1.json differs from the generator's output")
    elif not sys.argv[1:]:
        path.write_text(text, encoding="ascii", newline="\n")
    else:
        sys.exit("usage: gen_weak_key.py [--check]")


if __name__ == "__main__":
    main()
