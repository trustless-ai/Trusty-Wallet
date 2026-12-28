// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Sha512} from "./Sha512.sol";

/// @title SLH-DSA-SHA2-192s pure verifier (FIPS 205) for impl-02
/// @notice Verifies pure-mode signatures with an empty context, as FIPS 205
///         Algorithm 22 (slh_verify) defines. It accepts no pre-hash variant.
///         F and PRF use SHA-256 (precompile 0x02). H, T_l and H_msg use SHA-512,
///         which this contract computes in Yul (see Sha512.sol).
///         Parameters (FIPS 205 Table 2): n=24, h=63, d=7, h'=9, a=14, k=17, lg_w=4,
///         m=39, len=51, pk 48 bytes, signature 16224 bytes.
///         PRF is not needed for verification and is not implemented here.
///         Scratch memory is allocated per call and holds all intermediate values.
///         The contract is not audited.
contract SlhDsaSha2_192sVerifier {
    uint256 internal constant PK_LEN = 48;
    uint256 internal constant SIG_LEN = 16224;
    uint256 internal constant HP = 9;            // h'
    uint256 internal constant D = 7;             // d
    uint256 internal constant A = 14;            // a
    uint256 internal constant K = 17;            // k
    uint256 internal constant WOTS_LEN = 51;     // len
    uint256 internal constant FORS_OFF = 24;     // signature offset of FORS, after R
    uint256 internal constant HT_OFF = 6144;     // 24 + k*(a+1)*n = 24 + 6120
    uint256 internal constant XMSS_LEN = 1440;   // (len + h') * n
    uint256 internal constant WOTS_LEN_BYTES = 1224; // len * n

    uint256 internal constant T_WOTS_HASH = 0;
    uint256 internal constant T_WOTS_PK = 1;
    uint256 internal constant T_TREE = 2;
    uint256 internal constant T_FORS_TREE = 3;
    uint256 internal constant T_FORS_ROOTS = 4;

    // Scratch layout inside the per-call allocation, byte offsets from `c`.
    uint256 internal constant O_PRE = 5888;   // 8 words, SHA-512 state after the seed block
    uint256 internal constant O_SEED = 6144;  // PK.seed, 24 bytes left-aligned
    uint256 internal constant O_ROOT = 6176;  // PK.root, 24 bytes left-aligned
    uint256 internal constant O_FIN = 6208;   // SHA-256 input (110 bytes) and output (32 bytes)
    uint256 internal constant O_BH = 6400;    // H input, 70 bytes
    uint256 internal constant O_BT = 6656;    // T_k input, 22 + 17*24 bytes
    uint256 internal constant O_BW = 7680;    // T_len input, 22 + 51*24 bytes
    uint256 internal constant O_DIG = 9216;   // H output
    uint256 internal constant O_DIGI = 9280;  // H_msg inner digest
    uint256 internal constant O_DIGM = 9344;  // MGF1 output (first 39 bytes used)
    uint256 internal constant O_DIGT = 9408;  // T_k output
    uint256 internal constant O_DIGW = 9472;  // T_len output
    uint256 internal constant O_MSG = 9536;   // H_msg input, message appended after 74 bytes
    uint256 internal constant SCRATCH_TOTAL = 9536;

    uint256 internal constant TOP192 = ~uint256(0) << 64;   // first 24 bytes of a word
    uint256 internal constant TOP72 = ~uint256(0) << 184;   // layer and tree address fields

    /// @notice Returns true only if `sig` is a valid pure SLH-DSA-SHA2-192s signature of
    ///         `msg` under `pk`. Wrong lengths return false rather than revert.
    function verify(bytes calldata pk, bytes calldata msg, bytes calldata sig) external returns (bool) {
        if (pk.length != PK_LEN || sig.length != SIG_LEN) return false;
        // +16 covers the 32-byte bit-length store that starts 16 bytes before the
        // end of the padded message in Sha512.hashFrom.
        uint256 c = _alloc(SCRATCH_TOTAL + msg.length + 256 + 16);
        uint256 pkOff;
        uint256 msgOff;
        uint256 sigOff;
        assembly {
            pkOff := pk.offset
            msgOff := msg.offset
            sigOff := sig.offset
        }
        _setup(c, pkOff);
        return _check(c, sigOff, msgOff, msg.length);
    }

    /// Loads PK.seed and PK.root into scratch and absorbs the seed block once.
    function _setup(uint256 c, uint256 pkOff) private {
        Sha512.init(c);
        uint256 seed = _cd(pkOff) & TOP192;
        _mst(c + O_SEED, seed);
        _mst(c + O_ROOT, _cd(pkOff + 24) & TOP192);
        // PK.seed || 0^(128 - n), the first block of every H and T_l input
        uint256 bh = c + O_BH;
        _mst(bh, seed);
        _mst(bh + 32, 0);
        _mst(bh + 64, 0);
        _mst(bh + 96, 0);
        Sha512.absorbBlock(c, c + Sha512.OFF_IV, bh, c + O_PRE);
    }

    /// Runs H_msg, FORS and the hypertree, then compares with PK.root.
    function _check(uint256 c, uint256 sigOff, uint256 msgOff, uint256 mlen) private returns (bool) {
        (uint256 md, uint256 tree, uint256 leaf) = _hMsg(c, sigOff, msgOff, mlen);
        uint256 forsPk = _fors(c, sigOff + FORS_OFF, md, tree, leaf);
        return _ht(c, sigOff + HT_OFF, forsPk, tree, leaf) == _mld(c + O_ROOT);
    }

    /// H_msg (FIPS 205 section 11.2.1) with MGF1-SHA-512, then the index split.
    function _hMsg(uint256 c, uint256 sigOff, uint256 msgOff, uint256 mlen)
        private
        returns (uint256 md, uint256 idxTree, uint256 idxLeaf)
    {
        uint256 mp = c + O_MSG;
        _mst(mp, _cd(sigOff) & TOP192);                 // R
        _mst(mp + 24, _mld(c + O_SEED));
        _mst(mp + 48, _mld(c + O_ROOT));
        _mst(mp + 72, 0);                               // M' = 0x00 || 0x00 || M
        assembly { calldatacopy(add(mp, 74), msgOff, mlen) }
        Sha512.hashFrom(c, c + Sha512.OFF_IV, mp, 74 + mlen, 74 + mlen, c + O_DIGI);

        // MGF1-SHA-512(R || PK.seed || inner, 39), one block with counter 0
        _mst(mp + 48, _mld(c + O_DIGI));
        _mst(mp + 80, _mld(c + O_DIGI + 32));
        _mst(mp + 112, 0);
        Sha512.hashFrom(c, c + Sha512.OFF_IV, mp, 116, 116, c + O_DIGM);

        uint256 d1 = _mld(c + O_DIGM);
        uint256 d2 = _mld(c + O_DIGM + 32);
        md = d1 >> 16;                                                               // bytes 0..29
        idxTree = (((d1 & 0xFFFF) << 40) | (d2 >> 216)) & ((uint256(1) << 54) - 1); // bytes 30..36
        idxLeaf = (d2 >> 200) & 0x1FF;                                               // bytes 37..38
    }

    /// FORS public key from the signature (FIPS 205 Algorithms 16 and 17).
    function _fors(uint256 c, uint256 base, uint256 md, uint256 tree, uint256 leaf) private returns (uint256) {
        uint256 ad = _adrsLT(0, tree);
        ad = _setType(ad, T_FORS_TREE);
        ad = _setKeyPair(ad, leaf);

        // T_k input begins with ADRS of FORS_ROOTS, written before the roots
        uint256 adr = _setKeyPair(_setType(ad, T_FORS_ROOTS), leaf);
        _mst(c + O_BT, adr);

        for (uint256 i = 0; i < K; i++) {
            uint256 off = base + i * 360;                          // sk (24) then auth (14 * 24)
            uint256 idx = (i << A) | ((md >> (240 - A * (i + 1))) & ((uint256(1) << A) - 1));
            uint256 node = _F(c, _setW7(_setW6(ad, 0), idx), _cd(off) & TOP192);
            for (uint256 j = 0; j < A; j++) {
                uint256 auth = _cd(off + 24 + 24 * j) & TOP192;
                uint256 adj = _setW7(_setW6(ad, j + 1), idx >> (j + 1));
                if (((idx >> j) & 1) == 0) {
                    node = _H(c, adj, node, auth);
                } else {
                    node = _H(c, adj, auth, node);
                }
            }
            _mst(c + O_BT + 22 + 24 * i, node);
        }
        Sha512.hashFrom(c, c + O_PRE, c + O_BT, 22 + 24 * K, 128 + 22 + 24 * K, c + O_DIGT);
        return _mld(c + O_DIGT) & TOP192;
    }

    /// Hypertree verification (FIPS 205 Algorithm 13).
    function _ht(uint256 c, uint256 base, uint256 node, uint256 tree, uint256 leaf) private returns (uint256) {
        for (uint256 j = 0; j < D; j++) {
            node = _xmssNode(c, base + j * XMSS_LEN, j, tree, leaf, node);
            leaf = tree & ((uint256(1) << HP) - 1);
            tree = tree >> HP;
        }
        return node;
    }

    /// One XMSS layer (FIPS 205 Algorithm 10): WOTS+ public key, then the Merkle path.
    function _xmssNode(uint256 c, uint256 base, uint256 layer, uint256 tree, uint256 leaf, uint256 msgNode)
        private
        returns (uint256)
    {
        uint256 adw = _setKeyPair(_setType(_adrsLT(layer, tree), T_WOTS_HASH), leaf);
        uint256 node = _wotsPk(c, base, adw, leaf, msgNode);

        uint256 adt = _setType(_adrsLT(layer, tree), T_TREE);
        for (uint256 k = 0; k < HP; k++) {
            uint256 auth = _cd(base + WOTS_LEN_BYTES + 24 * k) & TOP192;
            uint256 adk = _setW7(_setW6(adt, k + 1), leaf >> (k + 1));
            if (((leaf >> k) & 1) == 0) {
                node = _H(c, adk, node, auth);
            } else {
                node = _H(c, adk, auth, node);
            }
        }
        return node;
    }

    /// WOTS+ public key from a signature (FIPS 205 Algorithms 6 and 8), with w = 16.
    function _wotsPk(uint256 c, uint256 base, uint256 adw, uint256 leaf, uint256 msgNode)
        private
        returns (uint256)
    {
        uint256 csum;
        for (uint256 i = 0; i < 48; i++) {
            csum += 15 - ((msgNode >> (252 - 4 * i)) & 0xF);
        }
        // T_len input begins with the WOTS_PK address, written before the chain values
        _mst(c + O_BW, _setKeyPair(_setType(adw, T_WOTS_PK), leaf));
        for (uint256 k = 0; k < WOTS_LEN; k++) {
            // digits: 48 message nibbles, then the 12-bit checksum as three nibbles
            uint256 dgt = k < 48 ? ((msgNode >> (252 - 4 * k)) & 0xF) : ((csum >> (4 * (50 - k))) & 0xF);
            uint256 x = _cd(base + 24 * k) & TOP192;
            uint256 adc = _setW6(adw, k);
            for (uint256 s = dgt; s < 15; s++) {
                x = _F(c, _setW7(adc, s), x);
            }
            _mst(c + O_BW + 22 + 24 * k, x);
        }
        Sha512.hashFrom(c, c + O_PRE, c + O_BW, 22 + WOTS_LEN_BYTES, 128 + 22 + WOTS_LEN_BYTES, c + O_DIGW);
        return _mld(c + O_DIGW) & TOP192;
    }

    /// F(PK.seed, ADRS, m) = Trunc_n(SHA-256(PK.seed || 0^(64-n) || ADRSc || m)), via precompile 0x02.
    function _F(uint256 c, uint256 adrs, uint256 x) private returns (uint256 y) {
        assembly {
            let fin := add(c, 6208)
            mstore(fin, mload(add(c, 6144)))
            mstore(add(fin, 32), 0)
            mstore(add(fin, 64), adrs)
            mstore(add(fin, 86), x)
            if iszero(staticcall(gas(), 2, fin, 110, add(fin, 128), 32)) { revert(0, 0) }
            y := and(mload(add(fin, 128)), not(0xFFFFFFFFFFFFFFFF))
        }
    }

    /// H(PK.seed, ADRS, l || r) = Trunc_n(SHA-512(PK.seed || 0^(128-n) || ADRSc || l || r)).
    /// The seed block is already absorbed in O_PRE.
    function _H(uint256 c, uint256 adrs, uint256 l, uint256 r) private returns (uint256) {
        uint256 bh = c + O_BH;
        _mst(bh, adrs);
        _mst(bh + 22, l);
        _mst(bh + 46, r);
        Sha512.hashFrom(c, c + O_PRE, bh, 70, 198, c + O_DIG);
        return _mld(c + O_DIG) & TOP192;
    }

    // ADRS is kept as its 22-byte compressed form, left-aligned in a word:
    // layer (1) | tree (8) | type (1) | keypair or word5 (4) | word6 (4) | word7 (4).
    function _adrsLT(uint256 layer, uint256 tree) private pure returns (uint256) {
        return (layer << 248) | (tree << 184);
    }

    function _setType(uint256 ad, uint256 t) private pure returns (uint256) {
        return (ad & TOP72) | (t << 176);
    }

    function _setKeyPair(uint256 ad, uint256 v) private pure returns (uint256) {
        return (ad & ~(uint256(0xFFFFFFFF) << 144)) | (v << 144);
    }

    function _setW6(uint256 ad, uint256 v) private pure returns (uint256) {
        return (ad & ~(uint256(0xFFFFFFFF) << 112)) | (v << 112);
    }

    function _alloc(uint256 size) private pure returns (uint256 p) {
        assembly {
            p := mload(0x40)
            mstore(0x40, add(p, size))
        }
    }

    function _setW7(uint256 ad, uint256 v) private pure returns (uint256) {
        return (ad & ~(uint256(0xFFFFFFFF) << 80)) | (v << 80);
    }

    function _cd(uint256 off) private pure returns (uint256 v) {
        assembly { v := calldataload(off) }
    }

    function _mld(uint256 p) private pure returns (uint256 v) {
        assembly { v := mload(p) }
    }

    function _mst(uint256 p, uint256 v) private pure {
        assembly { mstore(p, v) }
    }
}
