// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title SHA-512 on raw memory (FIPS 180-4) for the impl-02 SLH-DSA verifier
/// @notice Only the operations SLH-DSA-SHA2-192s needs. The EVM has no SHA-512
///         precompile, so the compression function is written in Yul as a rolled
///         80-round loop with a 16-word message-schedule ring and the schedule
///         recurrence fused into the rounds (no full 80-round unroll).
///         Each state and schedule word is held doubled, x | (x << 64), so every
///         64-bit rotation is a single shr and Sigma is three shr plus two xor.
///         The 8 working variables stay in stack locals and are renamed across
///         rounds instead of being moved. Masking is only needed when a doubled
///         word is produced or when the final feed-forward is written.
///         The caller supplies all scratch memory, see SCRATCH_SIZE.
library Sha512 {
    uint256 internal constant OFF_ST = 0;     // 8 words, chaining state
    uint256 internal constant OFF_WK = 256;   // reserved; working vars live on the stack
    uint256 internal constant OFF_WS = 512;   // 16 words, message schedule ring
    uint256 internal constant OFF_KT = 3072;  // 80 words, round constants K
    uint256 internal constant OFF_IV = 5632;  // 8 words, initial hash value
    uint256 internal constant SCRATCH_SIZE = 5888;

    /// Writes the round constants and the initial hash value into scratch.
    function init(uint256 sc) internal {
        assembly {
        mstore(add(sc, 5632), 0x6a09e667f3bcc908)
        mstore(add(sc, 5664), 0xbb67ae8584caa73b)
        mstore(add(sc, 5696), 0x3c6ef372fe94f82b)
        mstore(add(sc, 5728), 0xa54ff53a5f1d36f1)
        mstore(add(sc, 5760), 0x510e527fade682d1)
        mstore(add(sc, 5792), 0x9b05688c2b3e6c1f)
        mstore(add(sc, 5824), 0x1f83d9abfb41bd6b)
        mstore(add(sc, 5856), 0x5be0cd19137e2179)
        mstore(add(sc, 3072), 0x428a2f98d728ae22)
        mstore(add(sc, 3104), 0x7137449123ef65cd)
        mstore(add(sc, 3136), 0xb5c0fbcfec4d3b2f)
        mstore(add(sc, 3168), 0xe9b5dba58189dbbc)
        mstore(add(sc, 3200), 0x3956c25bf348b538)
        mstore(add(sc, 3232), 0x59f111f1b605d019)
        mstore(add(sc, 3264), 0x923f82a4af194f9b)
        mstore(add(sc, 3296), 0xab1c5ed5da6d8118)
        mstore(add(sc, 3328), 0xd807aa98a3030242)
        mstore(add(sc, 3360), 0x12835b0145706fbe)
        mstore(add(sc, 3392), 0x243185be4ee4b28c)
        mstore(add(sc, 3424), 0x550c7dc3d5ffb4e2)
        mstore(add(sc, 3456), 0x72be5d74f27b896f)
        mstore(add(sc, 3488), 0x80deb1fe3b1696b1)
        mstore(add(sc, 3520), 0x9bdc06a725c71235)
        mstore(add(sc, 3552), 0xc19bf174cf692694)
        mstore(add(sc, 3584), 0xe49b69c19ef14ad2)
        mstore(add(sc, 3616), 0xefbe4786384f25e3)
        mstore(add(sc, 3648), 0x0fc19dc68b8cd5b5)
        mstore(add(sc, 3680), 0x240ca1cc77ac9c65)
        mstore(add(sc, 3712), 0x2de92c6f592b0275)
        mstore(add(sc, 3744), 0x4a7484aa6ea6e483)
        mstore(add(sc, 3776), 0x5cb0a9dcbd41fbd4)
        mstore(add(sc, 3808), 0x76f988da831153b5)
        mstore(add(sc, 3840), 0x983e5152ee66dfab)
        mstore(add(sc, 3872), 0xa831c66d2db43210)
        mstore(add(sc, 3904), 0xb00327c898fb213f)
        mstore(add(sc, 3936), 0xbf597fc7beef0ee4)
        mstore(add(sc, 3968), 0xc6e00bf33da88fc2)
        mstore(add(sc, 4000), 0xd5a79147930aa725)
        mstore(add(sc, 4032), 0x06ca6351e003826f)
        mstore(add(sc, 4064), 0x142929670a0e6e70)
        mstore(add(sc, 4096), 0x27b70a8546d22ffc)
        mstore(add(sc, 4128), 0x2e1b21385c26c926)
        mstore(add(sc, 4160), 0x4d2c6dfc5ac42aed)
        mstore(add(sc, 4192), 0x53380d139d95b3df)
        mstore(add(sc, 4224), 0x650a73548baf63de)
        mstore(add(sc, 4256), 0x766a0abb3c77b2a8)
        mstore(add(sc, 4288), 0x81c2c92e47edaee6)
        mstore(add(sc, 4320), 0x92722c851482353b)
        mstore(add(sc, 4352), 0xa2bfe8a14cf10364)
        mstore(add(sc, 4384), 0xa81a664bbc423001)
        mstore(add(sc, 4416), 0xc24b8b70d0f89791)
        mstore(add(sc, 4448), 0xc76c51a30654be30)
        mstore(add(sc, 4480), 0xd192e819d6ef5218)
        mstore(add(sc, 4512), 0xd69906245565a910)
        mstore(add(sc, 4544), 0xf40e35855771202a)
        mstore(add(sc, 4576), 0x106aa07032bbd1b8)
        mstore(add(sc, 4608), 0x19a4c116b8d2d0c8)
        mstore(add(sc, 4640), 0x1e376c085141ab53)
        mstore(add(sc, 4672), 0x2748774cdf8eeb99)
        mstore(add(sc, 4704), 0x34b0bcb5e19b48a8)
        mstore(add(sc, 4736), 0x391c0cb3c5c95a63)
        mstore(add(sc, 4768), 0x4ed8aa4ae3418acb)
        mstore(add(sc, 4800), 0x5b9cca4f7763e373)
        mstore(add(sc, 4832), 0x682e6ff3d6b2b8a3)
        mstore(add(sc, 4864), 0x748f82ee5defb2fc)
        mstore(add(sc, 4896), 0x78a5636f43172f60)
        mstore(add(sc, 4928), 0x84c87814a1f0ab72)
        mstore(add(sc, 4960), 0x8cc702081a6439ec)
        mstore(add(sc, 4992), 0x90befffa23631e28)
        mstore(add(sc, 5024), 0xa4506cebde82bde9)
        mstore(add(sc, 5056), 0xbef9a3f7b2c67915)
        mstore(add(sc, 5088), 0xc67178f2e372532b)
        mstore(add(sc, 5120), 0xca273eceea26619c)
        mstore(add(sc, 5152), 0xd186b8c721c0c207)
        mstore(add(sc, 5184), 0xeada7dd6cde0eb1e)
        mstore(add(sc, 5216), 0xf57d4f7fee6ed178)
        mstore(add(sc, 5248), 0x06f067aa72176fba)
        mstore(add(sc, 5280), 0x0a637dc5a2c898a6)
        mstore(add(sc, 5312), 0x113f9804bef90dae)
        mstore(add(sc, 5344), 0x1b710b35131c471b)
        mstore(add(sc, 5376), 0x28db77f523047d84)
        mstore(add(sc, 5408), 0x32caab7b40c72493)
        mstore(add(sc, 5440), 0x3c9ebe0a15c9bebc)
        mstore(add(sc, 5472), 0x431d67c49c100d4c)
        mstore(add(sc, 5504), 0x4cc5d4becb3e42b6)
        mstore(add(sc, 5536), 0x597f299cfc657e2a)
        mstore(add(sc, 5568), 0x5fcb6fab3ad6faec)
        mstore(add(sc, 5600), 0x6c44198c4a475817)
        }
    }

    /// Compresses one 128-byte block at `blk` from the state at `initSt` and writes the
    /// 8 resulting state words (one per 32-byte word) to `out`. Absorbs a fixed prefix.
    function absorbBlock(uint256 sc, uint256 initSt, uint256 blk, uint256 out) internal {
        _run(sc, initSt, blk, 128, 128, out, true);
    }

    /// Hashes the `dl` bytes at `dp`, after the state at `initSt`. `tl` is the total
    /// message length in bytes including any absorbed prefix. Pads in place, so the caller
    /// must provide dp + ceil((dl + 17) / 128) * 128 + 16 bytes of writable memory.
    /// Writes the 64-byte digest to `out`.
    function hashFrom(uint256 sc, uint256 initSt, uint256 dp, uint256 dl, uint256 tl, uint256 out) internal {
        _run(sc, initSt, dp, dl, tl, out, false);
    }

    /// Standard SHA-512 of the `len` bytes at `dp`, writes the 64-byte digest to `out`.
    function digest(uint256 sc, uint256 dp, uint256 len, uint256 out) internal {
        hashFrom(sc, sc + OFF_IV, dp, len, len, out);
    }

    function _run(
        uint256 sc,
        uint256 initSt,
        uint256 dp,
        uint256 dl,
        uint256 tl,
        uint256 out,
        bool absorbOnly
    ) private {
        assembly {
            function compress(s, blk) {
                // W ring: 16 doubled words at s+512..s+1023, initialized from blk.
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let x := mload(add(blk, shl(5, k)))
                    let o := add(add(s, 512), shl(7, k))
                    let w := and(shr(192, x), 0xFFFFFFFFFFFFFFFF)
                    mstore(o, or(w, shl(64, w)))
                    w := and(shr(128, x), 0xFFFFFFFFFFFFFFFF)
                    mstore(add(o, 32), or(w, shl(64, w)))
                    w := and(shr(64, x), 0xFFFFFFFFFFFFFFFF)
                    mstore(add(o, 64), or(w, shl(64, w)))
                    w := and(x, 0xFFFFFFFFFFFFFFFF)
                    mstore(add(o, 96), or(w, shl(64, w)))
                }

                // Working variables; role a and role e stay cleanly doubled.
                let a := mload(s)
                let b := mload(add(s, 32))
                let c := mload(add(s, 64))
                let d := mload(add(s, 96))
                let e := mload(add(s, 128))
                let f := mload(add(s, 160))
                let g := mload(add(s, 192))
                let h := mload(add(s, 224))
                a := or(a, shl(64, a))
                e := or(e, shl(64, e))
                mstore(0, s)

                // Rounds 0..15 (initial W[0..15]), K at s+3072.
                let q := add(s, 3072)
                {
                    {
                        let t1 := add(add(add(add(h, xor(xor(shr(14, e), shr(18, e)), shr(41, e))), xor(g, and(e, xor(f, g)))), mload(add(q, 0))), and(mload(add(s, 512)), 0xFFFFFFFFFFFFFFFF))
                        d := add(d, t1)
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                        h := add(t1, add(xor(xor(shr(28, a), shr(34, a)), shr(39, a)), xor(and(xor(a, b), xor(b, c)), b)))
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                    }
                    {
                        let t1 := add(add(add(add(g, xor(xor(shr(14, d), shr(18, d)), shr(41, d))), xor(f, and(d, xor(e, f)))), mload(add(q, 32))), and(mload(add(s, 544)), 0xFFFFFFFFFFFFFFFF))
                        c := add(c, t1)
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                        g := add(t1, add(xor(xor(shr(28, h), shr(34, h)), shr(39, h)), xor(and(xor(h, a), xor(a, b)), a)))
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                    }
                    {
                        let t1 := add(add(add(add(f, xor(xor(shr(14, c), shr(18, c)), shr(41, c))), xor(e, and(c, xor(d, e)))), mload(add(q, 64))), and(mload(add(s, 576)), 0xFFFFFFFFFFFFFFFF))
                        b := add(b, t1)
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                        f := add(t1, add(xor(xor(shr(28, g), shr(34, g)), shr(39, g)), xor(and(xor(g, h), xor(h, a)), h)))
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                    }
                    {
                        let t1 := add(add(add(add(e, xor(xor(shr(14, b), shr(18, b)), shr(41, b))), xor(d, and(b, xor(c, d)))), mload(add(q, 96))), and(mload(add(s, 608)), 0xFFFFFFFFFFFFFFFF))
                        a := add(a, t1)
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                        e := add(t1, add(xor(xor(shr(28, f), shr(34, f)), shr(39, f)), xor(and(xor(f, g), xor(g, h)), g)))
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                    }
                    {
                        let t1 := add(add(add(add(d, xor(xor(shr(14, a), shr(18, a)), shr(41, a))), xor(c, and(a, xor(b, c)))), mload(add(q, 128))), and(mload(add(s, 640)), 0xFFFFFFFFFFFFFFFF))
                        h := add(h, t1)
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                        d := add(t1, add(xor(xor(shr(28, e), shr(34, e)), shr(39, e)), xor(and(xor(e, f), xor(f, g)), f)))
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                    }
                    {
                        let t1 := add(add(add(add(c, xor(xor(shr(14, h), shr(18, h)), shr(41, h))), xor(b, and(h, xor(a, b)))), mload(add(q, 160))), and(mload(add(s, 672)), 0xFFFFFFFFFFFFFFFF))
                        g := add(g, t1)
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                        c := add(t1, add(xor(xor(shr(28, d), shr(34, d)), shr(39, d)), xor(and(xor(d, e), xor(e, f)), e)))
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                    }
                    {
                        let t1 := add(add(add(add(b, xor(xor(shr(14, g), shr(18, g)), shr(41, g))), xor(a, and(g, xor(h, a)))), mload(add(q, 192))), and(mload(add(s, 704)), 0xFFFFFFFFFFFFFFFF))
                        f := add(f, t1)
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                        b := add(t1, add(xor(xor(shr(28, c), shr(34, c)), shr(39, c)), xor(and(xor(c, d), xor(d, e)), d)))
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                    }
                    {
                        let t1 := add(add(add(add(a, xor(xor(shr(14, f), shr(18, f)), shr(41, f))), xor(h, and(f, xor(g, h)))), mload(add(q, 224))), and(mload(add(s, 736)), 0xFFFFFFFFFFFFFFFF))
                        e := add(e, t1)
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                        a := add(t1, add(xor(xor(shr(28, b), shr(34, b)), shr(39, b)), xor(and(xor(b, c), xor(c, d)), c)))
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                    }
                    {
                        let t1 := add(add(add(add(h, xor(xor(shr(14, e), shr(18, e)), shr(41, e))), xor(g, and(e, xor(f, g)))), mload(add(q, 256))), and(mload(add(s, 768)), 0xFFFFFFFFFFFFFFFF))
                        d := add(d, t1)
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                        h := add(t1, add(xor(xor(shr(28, a), shr(34, a)), shr(39, a)), xor(and(xor(a, b), xor(b, c)), b)))
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                    }
                    {
                        let t1 := add(add(add(add(g, xor(xor(shr(14, d), shr(18, d)), shr(41, d))), xor(f, and(d, xor(e, f)))), mload(add(q, 288))), and(mload(add(s, 800)), 0xFFFFFFFFFFFFFFFF))
                        c := add(c, t1)
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                        g := add(t1, add(xor(xor(shr(28, h), shr(34, h)), shr(39, h)), xor(and(xor(h, a), xor(a, b)), a)))
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                    }
                    {
                        let t1 := add(add(add(add(f, xor(xor(shr(14, c), shr(18, c)), shr(41, c))), xor(e, and(c, xor(d, e)))), mload(add(q, 320))), and(mload(add(s, 832)), 0xFFFFFFFFFFFFFFFF))
                        b := add(b, t1)
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                        f := add(t1, add(xor(xor(shr(28, g), shr(34, g)), shr(39, g)), xor(and(xor(g, h), xor(h, a)), h)))
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                    }
                    {
                        let t1 := add(add(add(add(e, xor(xor(shr(14, b), shr(18, b)), shr(41, b))), xor(d, and(b, xor(c, d)))), mload(add(q, 352))), and(mload(add(s, 864)), 0xFFFFFFFFFFFFFFFF))
                        a := add(a, t1)
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                        e := add(t1, add(xor(xor(shr(28, f), shr(34, f)), shr(39, f)), xor(and(xor(f, g), xor(g, h)), g)))
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                    }
                    {
                        let t1 := add(add(add(add(d, xor(xor(shr(14, a), shr(18, a)), shr(41, a))), xor(c, and(a, xor(b, c)))), mload(add(q, 384))), and(mload(add(s, 896)), 0xFFFFFFFFFFFFFFFF))
                        h := add(h, t1)
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                        d := add(t1, add(xor(xor(shr(28, e), shr(34, e)), shr(39, e)), xor(and(xor(e, f), xor(f, g)), f)))
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                    }
                    {
                        let t1 := add(add(add(add(c, xor(xor(shr(14, h), shr(18, h)), shr(41, h))), xor(b, and(h, xor(a, b)))), mload(add(q, 416))), and(mload(add(s, 928)), 0xFFFFFFFFFFFFFFFF))
                        g := add(g, t1)
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                        c := add(t1, add(xor(xor(shr(28, d), shr(34, d)), shr(39, d)), xor(and(xor(d, e), xor(e, f)), e)))
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                    }
                    {
                        let t1 := add(add(add(add(b, xor(xor(shr(14, g), shr(18, g)), shr(41, g))), xor(a, and(g, xor(h, a)))), mload(add(q, 448))), and(mload(add(s, 960)), 0xFFFFFFFFFFFFFFFF))
                        f := add(f, t1)
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                        b := add(t1, add(xor(xor(shr(28, c), shr(34, c)), shr(39, c)), xor(and(xor(c, d), xor(d, e)), d)))
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                    }
                    {
                        let t1 := add(add(add(add(a, xor(xor(shr(14, f), shr(18, f)), shr(41, f))), xor(h, and(f, xor(g, h)))), mload(add(q, 480))), and(mload(add(s, 992)), 0xFFFFFFFFFFFFFFFF))
                        e := add(e, t1)
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                        a := add(t1, add(xor(xor(shr(28, b), shr(34, b)), shr(39, b)), xor(and(xor(b, c), xor(c, d)), c)))
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                    }
                }
                q := add(q, 512)
                // Rounds 16..79: four pairs of 16 rounds with fused schedule.
                for { let i := 0 } lt(i, 4) { i := add(i, 1) q := add(q, 512) } {
                    {
                        let w15 := mload(add(s, 544))
                        let w2 := mload(add(s, 960))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 800))), add(s0w, mload(add(s, 512)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 512), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(h, xor(xor(shr(14, e), shr(18, e)), shr(41, e))), xor(g, and(e, xor(f, g)))), mload(add(q, 0))), nw)
                        d := add(d, t1)
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                        h := add(t1, add(xor(xor(shr(28, a), shr(34, a)), shr(39, a)), xor(and(xor(a, b), xor(b, c)), b)))
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                    }
                    {
                        let w15 := mload(add(s, 576))
                        let w2 := mload(add(s, 992))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 832))), add(s0w, mload(add(s, 544)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 544), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(g, xor(xor(shr(14, d), shr(18, d)), shr(41, d))), xor(f, and(d, xor(e, f)))), mload(add(q, 32))), nw)
                        c := add(c, t1)
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                        g := add(t1, add(xor(xor(shr(28, h), shr(34, h)), shr(39, h)), xor(and(xor(h, a), xor(a, b)), a)))
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                    }
                    {
                        let w15 := mload(add(s, 608))
                        let w2 := mload(add(s, 512))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 864))), add(s0w, mload(add(s, 576)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 576), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(f, xor(xor(shr(14, c), shr(18, c)), shr(41, c))), xor(e, and(c, xor(d, e)))), mload(add(q, 64))), nw)
                        b := add(b, t1)
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                        f := add(t1, add(xor(xor(shr(28, g), shr(34, g)), shr(39, g)), xor(and(xor(g, h), xor(h, a)), h)))
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                    }
                    {
                        let w15 := mload(add(s, 640))
                        let w2 := mload(add(s, 544))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 896))), add(s0w, mload(add(s, 608)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 608), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(e, xor(xor(shr(14, b), shr(18, b)), shr(41, b))), xor(d, and(b, xor(c, d)))), mload(add(q, 96))), nw)
                        a := add(a, t1)
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                        e := add(t1, add(xor(xor(shr(28, f), shr(34, f)), shr(39, f)), xor(and(xor(f, g), xor(g, h)), g)))
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                    }
                    {
                        let w15 := mload(add(s, 672))
                        let w2 := mload(add(s, 576))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 928))), add(s0w, mload(add(s, 640)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 640), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(d, xor(xor(shr(14, a), shr(18, a)), shr(41, a))), xor(c, and(a, xor(b, c)))), mload(add(q, 128))), nw)
                        h := add(h, t1)
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                        d := add(t1, add(xor(xor(shr(28, e), shr(34, e)), shr(39, e)), xor(and(xor(e, f), xor(f, g)), f)))
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                    }
                    {
                        let w15 := mload(add(s, 704))
                        let w2 := mload(add(s, 608))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 960))), add(s0w, mload(add(s, 672)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 672), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(c, xor(xor(shr(14, h), shr(18, h)), shr(41, h))), xor(b, and(h, xor(a, b)))), mload(add(q, 160))), nw)
                        g := add(g, t1)
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                        c := add(t1, add(xor(xor(shr(28, d), shr(34, d)), shr(39, d)), xor(and(xor(d, e), xor(e, f)), e)))
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                    }
                    {
                        let w15 := mload(add(s, 736))
                        let w2 := mload(add(s, 640))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 992))), add(s0w, mload(add(s, 704)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 704), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(b, xor(xor(shr(14, g), shr(18, g)), shr(41, g))), xor(a, and(g, xor(h, a)))), mload(add(q, 192))), nw)
                        f := add(f, t1)
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                        b := add(t1, add(xor(xor(shr(28, c), shr(34, c)), shr(39, c)), xor(and(xor(c, d), xor(d, e)), d)))
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                    }
                    {
                        let w15 := mload(add(s, 768))
                        let w2 := mload(add(s, 672))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 512))), add(s0w, mload(add(s, 736)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 736), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(a, xor(xor(shr(14, f), shr(18, f)), shr(41, f))), xor(h, and(f, xor(g, h)))), mload(add(q, 224))), nw)
                        e := add(e, t1)
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                        a := add(t1, add(xor(xor(shr(28, b), shr(34, b)), shr(39, b)), xor(and(xor(b, c), xor(c, d)), c)))
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                    }
                    {
                        let w15 := mload(add(s, 800))
                        let w2 := mload(add(s, 704))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 544))), add(s0w, mload(add(s, 768)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 768), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(h, xor(xor(shr(14, e), shr(18, e)), shr(41, e))), xor(g, and(e, xor(f, g)))), mload(add(q, 256))), nw)
                        d := add(d, t1)
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                        h := add(t1, add(xor(xor(shr(28, a), shr(34, a)), shr(39, a)), xor(and(xor(a, b), xor(b, c)), b)))
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                    }
                    {
                        let w15 := mload(add(s, 832))
                        let w2 := mload(add(s, 736))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 576))), add(s0w, mload(add(s, 800)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 800), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(g, xor(xor(shr(14, d), shr(18, d)), shr(41, d))), xor(f, and(d, xor(e, f)))), mload(add(q, 288))), nw)
                        c := add(c, t1)
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                        g := add(t1, add(xor(xor(shr(28, h), shr(34, h)), shr(39, h)), xor(and(xor(h, a), xor(a, b)), a)))
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                    }
                    {
                        let w15 := mload(add(s, 864))
                        let w2 := mload(add(s, 768))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 608))), add(s0w, mload(add(s, 832)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 832), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(f, xor(xor(shr(14, c), shr(18, c)), shr(41, c))), xor(e, and(c, xor(d, e)))), mload(add(q, 320))), nw)
                        b := add(b, t1)
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                        f := add(t1, add(xor(xor(shr(28, g), shr(34, g)), shr(39, g)), xor(and(xor(g, h), xor(h, a)), h)))
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                    }
                    {
                        let w15 := mload(add(s, 896))
                        let w2 := mload(add(s, 800))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 640))), add(s0w, mload(add(s, 864)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 864), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(e, xor(xor(shr(14, b), shr(18, b)), shr(41, b))), xor(d, and(b, xor(c, d)))), mload(add(q, 352))), nw)
                        a := add(a, t1)
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                        e := add(t1, add(xor(xor(shr(28, f), shr(34, f)), shr(39, f)), xor(and(xor(f, g), xor(g, h)), g)))
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                    }
                    {
                        let w15 := mload(add(s, 928))
                        let w2 := mload(add(s, 832))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 672))), add(s0w, mload(add(s, 896)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 896), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(d, xor(xor(shr(14, a), shr(18, a)), shr(41, a))), xor(c, and(a, xor(b, c)))), mload(add(q, 384))), nw)
                        h := add(h, t1)
                        h := or(and(h, 0xFFFFFFFFFFFFFFFF), shl(64, h))
                        d := add(t1, add(xor(xor(shr(28, e), shr(34, e)), shr(39, e)), xor(and(xor(e, f), xor(f, g)), f)))
                        d := or(and(d, 0xFFFFFFFFFFFFFFFF), shl(64, d))
                    }
                    {
                        let w15 := mload(add(s, 960))
                        let w2 := mload(add(s, 864))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 704))), add(s0w, mload(add(s, 928)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 928), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(c, xor(xor(shr(14, h), shr(18, h)), shr(41, h))), xor(b, and(h, xor(a, b)))), mload(add(q, 416))), nw)
                        g := add(g, t1)
                        g := or(and(g, 0xFFFFFFFFFFFFFFFF), shl(64, g))
                        c := add(t1, add(xor(xor(shr(28, d), shr(34, d)), shr(39, d)), xor(and(xor(d, e), xor(e, f)), e)))
                        c := or(and(c, 0xFFFFFFFFFFFFFFFF), shl(64, c))
                    }
                    {
                        let w15 := mload(add(s, 992))
                        let w2 := mload(add(s, 896))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 736))), add(s0w, mload(add(s, 960)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 960), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(b, xor(xor(shr(14, g), shr(18, g)), shr(41, g))), xor(a, and(g, xor(h, a)))), mload(add(q, 448))), nw)
                        f := add(f, t1)
                        f := or(and(f, 0xFFFFFFFFFFFFFFFF), shl(64, f))
                        b := add(t1, add(xor(xor(shr(28, c), shr(34, c)), shr(39, c)), xor(and(xor(c, d), xor(d, e)), d)))
                        b := or(and(b, 0xFFFFFFFFFFFFFFFF), shl(64, b))
                    }
                    {
                        let w15 := mload(add(s, 512))
                        let w2 := mload(add(s, 928))
                        let s0w := xor(xor(shr(1, w15), shr(8, w15)), shr(71, w15))
                        let s1w := xor(xor(shr(19, w2), shr(61, w2)), shr(70, w2))
                        let nw := and(add(add(s1w, mload(add(s, 768))), add(s0w, mload(add(s, 992)))), 0xFFFFFFFFFFFFFFFF)
                        mstore(add(s, 992), or(nw, shl(64, nw)))
                        let t1 := add(add(add(add(a, xor(xor(shr(14, f), shr(18, f)), shr(41, f))), xor(h, and(f, xor(g, h)))), mload(add(q, 480))), nw)
                        e := add(e, t1)
                        e := or(and(e, 0xFFFFFFFFFFFFFFFF), shl(64, e))
                        a := add(t1, add(xor(xor(shr(28, b), shr(34, b)), shr(39, b)), xor(and(xor(b, c), xor(c, d)), c)))
                        a := or(and(a, 0xFFFFFFFFFFFFFFFF), shl(64, a))
                    }
                }

                // 80 = 10 * 8, so the role renaming returns to identity.
                let r := mload(0)
                mstore(r, and(add(mload(r), a), 0xFFFFFFFFFFFFFFFF))
                mstore(add(r, 32), and(add(mload(add(r, 32)), b), 0xFFFFFFFFFFFFFFFF))
                mstore(add(r, 64), and(add(mload(add(r, 64)), c), 0xFFFFFFFFFFFFFFFF))
                mstore(add(r, 96), and(add(mload(add(r, 96)), d), 0xFFFFFFFFFFFFFFFF))
                mstore(add(r, 128), and(add(mload(add(r, 128)), e), 0xFFFFFFFFFFFFFFFF))
                mstore(add(r, 160), and(add(mload(add(r, 160)), f), 0xFFFFFFFFFFFFFFFF))
                mstore(add(r, 192), and(add(mload(add(r, 192)), g), 0xFFFFFFFFFFFFFFFF))
                mstore(add(r, 224), and(add(mload(add(r, 224)), h), 0xFFFFFFFFFFFFFFFF))
            }

            let st := sc
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                mstore(add(st, shl(5, i)), mload(add(initSt, shl(5, i))))
            }

            let pl := dl
            if iszero(absorbOnly) {
                pl := mul(div(add(dl, 144), 128), 128)
                mstore8(add(dp, dl), 0x80)
                for { let p := add(dl, 1) } lt(p, sub(pl, 16)) { p := add(p, 32) } {
                    mstore(add(dp, p), 0)
                }
                // 128-bit big-endian bit length in the last 16 bytes of the padded message
                mstore(add(dp, sub(pl, 16)), shl(128, mul(tl, 8)))
            }

            for { let b := 0 } lt(b, pl) { b := add(b, 128) } {
                compress(sc, add(dp, b))
            }

            if absorbOnly {
                for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                    mstore(add(out, shl(5, i)), mload(add(st, shl(5, i))))
                }
            }
            if iszero(absorbOnly) {
                let w0 := mload(st)
                let w1 := mload(add(st, 32))
                let w2 := mload(add(st, 64))
                let w3 := mload(add(st, 96))
                let w4 := mload(add(st, 128))
                let w5 := mload(add(st, 160))
                let w6 := mload(add(st, 192))
                let w7 := mload(add(st, 224))
                mstore(out, or(or(or(shl(192, w0), shl(128, w1)), shl(64, w2)), w3))
                mstore(add(out, 32), or(or(or(shl(192, w4), shl(128, w5)), shl(64, w6)), w7))
            }
        }
    }
}
