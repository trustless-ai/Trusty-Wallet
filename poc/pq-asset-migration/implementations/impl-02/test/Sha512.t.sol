// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {TestBase} from "./TestBase.sol";
import {Sha512Harness} from "./Sha512Harness.sol";

/// Known answers from Python hashlib (scripts/gen_sha512_kat.py).
contract Sha512Test is TestBase {
    Sha512Harness internal h;

    function setUp() public {
        h = new Sha512Harness();
    }

    function _check(string memory name) internal {
        bytes memory input = readHex(string.concat("sha512_", name, ".in"));
        bytes memory expected = readHex(string.concat("sha512_", name, ".out"));
        bytes memory got = h.digestOf(input);
        assertTrue(keccak256(got) == keccak256(expected), string.concat("digest mismatch ", name));
    }

    function test_kat_len0() public { _check("len0"); }
    function test_kat_len1() public { _check("len1"); }
    function test_kat_len111() public { _check("len111"); }
    function test_kat_len112() public { _check("len112"); }
    function test_kat_len127() public { _check("len127"); }
    function test_kat_len128() public { _check("len128"); }
    function test_kat_len239() public { _check("len239"); }
    function test_kat_len240() public { _check("len240"); }
    function test_kat_len1000() public { _check("len1000"); }

    function _checkPrefix(string memory name, uint256 tailLen) internal {
        bytes memory input = readHex(string.concat("sha512_", name, ".in"));
        bytes memory expected = readHex(string.concat("sha512_", name, ".out"));
        bytes memory prefix = new bytes(128);
        bytes memory tail = new bytes(tailLen);
        for (uint256 i = 0; i < 128; i++) prefix[i] = input[i];
        for (uint256 i = 0; i < tailLen; i++) tail[i] = input[128 + i];
        bytes memory got = h.prefixDigest(prefix, tail);
        assertTrue(keccak256(got) == keccak256(expected), string.concat("prefix digest mismatch ", name));
    }

    function test_prefixAbsorb_tail70() public { _checkPrefix("prefix_tail70", 70); }
    function test_prefixAbsorb_tail430() public { _checkPrefix("prefix_tail430", 430); }
    function test_prefixAbsorb_tail1246() public { _checkPrefix("prefix_tail1246", 1246); }
}
