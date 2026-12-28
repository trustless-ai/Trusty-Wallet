// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {TestBase} from "./TestBase.sol";
import {SlhDsaSha2_192sVerifier} from "../contracts/SlhDsaSha2_192s.sol";
import {Sha512} from "../contracts/Sha512.sol";

/// Positive and negative checks for the SLH-DSA-SHA2-192s verifier.
/// Keys and signatures come from OpenSSL 4.1.1 (scripts/gen_slh_fixtures.py). TEST KEYS ONLY.
contract SlhDsaTest is TestBase {
    SlhDsaSha2_192sVerifier internal v;
    bytes internal pkA;
    bytes internal pkB;
    bytes internal msgHello;
    bytes internal sigHello;

    // FIPS 205 layout offsets inside the 16224-byte signature
    uint256 internal constant FORS_OFF = 24;
    uint256 internal constant HT_OFF = 6144;
    uint256 internal constant XMSS_LEN = 1440;

    function setUp() public {
        v = new SlhDsaSha2_192sVerifier();
        pkA = readHex("pk_a.hex");
        pkB = readHex("pk_b.hex");
        msgHello = readHex("msg_hello.hex");
        sigHello = readHex("sig_msg_hello.hex");
    }

    function _flip(bytes memory data, uint256 index) internal pure returns (bytes memory out) {
        out = new bytes(data.length);
        for (uint256 i = 0; i < data.length; i++) out[i] = data[i];
        out[index] = bytes1(uint8(out[index]) ^ 0x01);
    }

    function _valid(string memory msgName, string memory sigName) internal returns (bool) {
        return v.verify(pkA, readHex(msgName), readHex(sigName));
    }

    // ---- valid signatures from OpenSSL ----

    function test_validEmptyMessage() public { assertTrue(_valid("msg_empty.hex", "sig_msg_empty.hex"), "empty"); }
    function test_validOneByte() public { assertTrue(_valid("msg_one.hex", "sig_msg_one.hex"), "one byte"); }
    function test_validHello() public { assertTrue(_valid("msg_hello.hex", "sig_msg_hello.hex"), "hello"); }
    function test_valid32() public { assertTrue(_valid("msg_32.hex", "sig_msg_32.hex"), "32 bytes"); }
    function test_valid200() public { assertTrue(_valid("msg_200.hex", "sig_msg_200.hex"), "200 bytes"); }
    function test_valid1000() public { assertTrue(_valid("msg_1000.hex", "sig_msg_1000.hex"), "1000 bytes"); }

    function test_validKeyBControl() public {
        assertTrue(v.verify(pkB, msgHello, readHex("sig_keyb_msg_hello.hex")), "key B signature under key B");
    }

    // ---- rejections ----

    function test_rejectWrongKey() public {
        assertTrue(!v.verify(pkA, msgHello, readHex("sig_keyb_msg_hello.hex")), "key B signature under key A");
    }

    function test_rejectOtherMessageSignature() public {
        // sig_msg_one.hex is a valid signature by pkA for msg_one.hex, not msgHello.
        assertTrue(v.verify(pkA, readHex("msg_one.hex"), readHex("sig_msg_one.hex")), "control for msg_one");
        assertTrue(!v.verify(pkA, msgHello, readHex("sig_msg_one.hex")), "signature for another message");
    }

    function test_rejectNonEmptyContext() public {
        assertTrue(!v.verify(pkA, msgHello, readHex("sig_ctx_abc_msg_hello.hex")), "context abc signature");
    }

    function test_rejectPrehashStyle() public {
        bytes memory sigPh = readHex("sig_prehash_framed.hex");
        assertTrue(!v.verify(pkA, msgHello, sigPh), "prehash-framed signature under original message");
        // Control: the same bytes verify as a pure signature over the framed message itself.
        assertTrue(v.verify(pkA, readHex("prehash_framed_msg.hex"), sigPh), "framed control");
    }

    function test_rejectMessageBitFlip() public {
        assertTrue(!v.verify(pkA, _flip(msgHello, 0), sigHello), "message byte 0");
    }

    function test_rejectMessageLastByte() public {
        bytes memory m = msgHello;
        m[m.length - 1] = bytes1(uint8(m[m.length - 1]) ^ 0x80);
        assertTrue(!v.verify(pkA, m, sigHello), "message last byte");
    }

    function test_rejectSeedBitFlip() public {
        assertTrue(!v.verify(_flip(pkA, 5), msgHello, sigHello), "PK.seed");
    }

    function test_rejectRootBitFlip() public {
        assertTrue(!v.verify(_flip(pkA, 30), msgHello, sigHello), "PK.root");
    }

    function test_rejectRBitFlip() public {
        assertTrue(!v.verify(pkA, msgHello, _flip(sigHello, 0)), "R");
    }

    function test_rejectForsBitFlipFirstTree() public {
        assertTrue(!v.verify(pkA, msgHello, _flip(sigHello, FORS_OFF + 5)), "FORS sk tree 0");
    }

    function test_rejectForsBitFlipLastTreeAuth() public {
        uint256 at = FORS_OFF + 16 * 360 + 24 + 13 * 24 + 5;
        assertTrue(!v.verify(pkA, msgHello, _flip(sigHello, at)), "FORS auth tree 16");
    }

    function test_rejectForsBitFlipLastTreeSk() public {
        uint256 at = FORS_OFF + 16 * 360 + 5;
        assertTrue(!v.verify(pkA, msgHello, _flip(sigHello, at)), "FORS sk tree 16");
    }

    function test_rejectForsBitFlipFirstTreeAuth0() public {
        uint256 at = FORS_OFF + 24 + 5;
        assertTrue(!v.verify(pkA, msgHello, _flip(sigHello, at)), "FORS auth[0] tree 0");
    }

    function test_rejectWotsChecksumChain48() public { _rejectLayer(0, 48 * 24 + 5); }
    function test_rejectWotsChecksumChain49() public { _rejectLayer(0, 49 * 24 + 5); }
    function test_rejectWotsChecksumChain50() public { _rejectLayer(0, 50 * 24 + 5); }

    function test_rejectHypertreeLayerWotsFlip0() public { _rejectLayer(0, 100); }
    function test_rejectHypertreeLayerWotsFlip1() public { _rejectLayer(1, 100); }
    function test_rejectHypertreeLayerWotsFlip2() public { _rejectLayer(2, 100); }
    function test_rejectHypertreeLayerWotsFlip3() public { _rejectLayer(3, 100); }
    function test_rejectHypertreeLayerWotsFlip4() public { _rejectLayer(4, 100); }
    function test_rejectHypertreeLayerWotsFlip5() public { _rejectLayer(5, 100); }
    function test_rejectHypertreeLayerWotsFlip6() public { _rejectLayer(6, 100); }
    function test_rejectHypertreeLayerAuthFlip0() public { _rejectLayer(0, 1224 + 24 * 4 + 7); }
    function test_rejectHypertreeLayerAuthFlip1() public { _rejectLayer(1, 1224 + 24 * 8 + 2); }
    function test_rejectHypertreeLayerAuthFlip2() public { _rejectLayer(2, 1224 + 24 * 8 + 2); }
    function test_rejectHypertreeLayerAuthFlip3() public { _rejectLayer(3, 1224 + 24 * 8 + 2); }
    function test_rejectHypertreeLayerAuthFlip4() public { _rejectLayer(4, 1224 + 24 * 8 + 2); }
    function test_rejectHypertreeLayerAuthFlip5() public { _rejectLayer(5, 1224 + 24 * 8 + 2); }
    function test_rejectHypertreeLayerAuthFlip6() public { _rejectLayer(6, 1224 + 24 * 8 + 2); }

    function _rejectLayer(uint256 layer, uint256 inLayer) internal {
        uint256 at = HT_OFF + layer * XMSS_LEN + inLayer;
        assertTrue(!v.verify(pkA, msgHello, _flip(sigHello, at)), string.concat("hypertree layer ", vm_toString(layer)));
    }

    function test_rejectShortSignature() public {
        bytes memory s = new bytes(16223);
        for (uint256 i = 0; i < 16223; i++) s[i] = sigHello[i];
        assertTrue(!v.verify(pkA, msgHello, s), "short signature");
    }

    function test_rejectLongSignature() public {
        bytes memory s = new bytes(16225);
        for (uint256 i = 0; i < 16224; i++) s[i] = sigHello[i];
        assertTrue(!v.verify(pkA, msgHello, s), "long signature");
    }

    function test_rejectEmptySignature() public {
        assertTrue(!v.verify(pkA, msgHello, new bytes(0)), "empty signature");
    }

    function test_rejectWrongPublicKeyLength() public {
        bytes memory shortPk = new bytes(47);
        for (uint256 i = 0; i < 47; i++) shortPk[i] = pkA[i];
        bytes memory longPk = new bytes(49);
        for (uint256 i = 0; i < 48; i++) longPk[i] = pkA[i];
        assertTrue(!v.verify(shortPk, msgHello, sigHello), "pk 47 bytes");
        assertTrue(!v.verify(longPk, msgHello, sigHello), "pk 49 bytes");
    }

    function test_rejectEmptyPublicKey() public {
        assertTrue(!v.verify(new bytes(0), msgHello, sigHello), "empty pk");
    }

    /// Regression for the 16-byte under-allocation reported in the Sha512 review:
    /// for verify's MGF1 input (dl = 116, tl = 116), the padded length is 256 and
    /// Sha512.hashFrom stores a 32-byte bit-length word at dp+240..dp+271. The word
    /// just past the old dp+256 boundary must stay untouched when 16 extra bytes are
    /// reserved. This calls the same Sha512.hashFrom path in frame with a sentinel.
    function test_noWritePastScratchAllocation() public {
        bytes memory buf = new bytes(6400);
        for (uint256 i = 0; i < buf.length; i++) buf[i] = 0xa5;
        uint256 sc;
        uint256 dp;
        uint256 out;
        uint256 oldEnd;
        uint256 newEnd;
        assembly {
            sc := add(buf, 32)
            dp := add(sc, 5888)
            out := add(sc, 6200)
            oldEnd := add(dp, 256)
            newEnd := add(dp, 272)
        }
        Sha512.init(sc);
        assembly {
            for { let i := 0 } lt(i, 116) { i := add(i, 32) } {
                mstore(add(dp, i), 0)
            }
        }
        Sha512.hashFrom(sc, sc + Sha512.OFF_IV, dp, 116, 116, out);
        uint256 wOld;
        uint256 wNew;
        uint256 lenWord;
        assembly {
            wOld := mload(oldEnd)
            wNew := mload(newEnd)
            lenWord := mload(add(dp, 240))
        }
        // The length store at dp+240..dp+271 writes 16 bytes into [dp+256, dp+272).
        assertEqUint(lenWord, 116 * 8 << 128, "bit length at dp + 240");
        assertTrue(
            wOld != 0xa5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5,
            "old dp + 256 boundary is written"
        );
        // With the +16 byte reservation used by verify(), the next allocation is untouched.
        assertEq(
            bytes32(wNew),
            0xa5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5,
            "no write past dp + 272"
        );
    }

    function vm_toString(uint256 x) internal pure returns (string memory) {
        return string(abi.encodePacked(bytes1(uint8(48 + x))));
    }
}
