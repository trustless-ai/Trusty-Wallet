#!/usr/bin/env python3
"""Derive SHA-512 initial hash values and round constants (FIPS 180-4 section 5.3.5, 4.2.3).

The values are the first 64 bits of the fractional parts of the square roots
(IV) and cube roots (K) of the first primes. They are computed with exact integer
roots, so no constant is typed by hand. Output is Solidity-ready lists.
"""
from math import isqrt


def first_primes(count):
    primes, n = [], 2
    while len(primes) < count:
        if all(n % p for p in primes if p * p <= n):
            primes.append(n)
        n += 1
    return primes


def iroot(x, k):
    # integer k-th root by binary search
    lo, hi = 0, 1 << ((x.bit_length() // k) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def frac64(p, k):
    # floor(frac(p^(1/k)) * 2^64) using scaled integer root
    scaled = iroot(p << (64 * k), k)
    return scaled & ((1 << 64) - 1)


if __name__ == "__main__":
    primes = first_primes(80)
    iv = [frac64(p, 2) for p in primes[:8]]
    kk = [frac64(p, 3) for p in primes[:80]]
    assert iv[0] == 0x6A09E667F3BCC908, hex(iv[0])
    assert kk[0] == 0x428A2F98D728AE22, hex(kk[0])
    assert kk[79] == 0x6C44198C4A475817, hex(kk[79])
    print("IV")
    for v in iv:
        print(f"0x{v:016x}")
    print("K")
    for v in kk:
        print(f"0x{v:016x}")
