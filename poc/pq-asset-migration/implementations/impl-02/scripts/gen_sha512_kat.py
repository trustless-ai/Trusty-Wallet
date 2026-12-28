#!/usr/bin/env python3
"""Write SHA-512 known-answer files with Python hashlib as the independent reference.

Usage: python3 scripts/gen_sha512_kat.py <fixtures_dir>
Each case k writes sha512_<k>.in (hex input) and sha512_<k>.out (hex digest).
Inputs are a fixed byte pattern so the Solidity tests need no RNG.
"""
import hashlib
import sys
from pathlib import Path

out_dir = Path(sys.argv[1])
out_dir.mkdir(parents=True, exist_ok=True)


def pattern(n, salt=11):
    return bytes((i * 37 + salt) % 256 for i in range(n))


cases = {}
for n in [0, 1, 111, 112, 127, 128, 239, 240, 1000]:
    cases[f"len{n}"] = pattern(n)

# prefix-absorption cases: a 128-byte prefix block followed by a tail, as used for H and T
seed_block = pattern(24, salt=5) + bytes(104)
for tail_len in [70, 430, 1246]:
    cases[f"prefix_tail{tail_len}"] = seed_block + pattern(tail_len, salt=99)

for name, data in cases.items():
    (out_dir / f"sha512_{name}.in").write_text("0x" + data.hex())
    (out_dir / f"sha512_{name}.out").write_text("0x" + hashlib.sha512(data).hexdigest())
print(f"wrote {len(cases)} cases to {out_dir}")
