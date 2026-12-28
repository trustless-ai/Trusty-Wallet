// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Sha512} from "../contracts/Sha512.sol";

/// Exposes the SHA-512 library to tests, for known-answer checks.
contract Sha512Harness {
    function digestOf(bytes memory data) external returns (bytes memory out) {
        uint256 sc;
        uint256 dp;
        assembly {
            sc := mload(0x40)
            mstore(0x40, add(sc, 5888))
            dp := mload(0x40)
            // room for padding: up to 144 extra bytes past the data
            mstore(0x40, add(dp, add(mload(data), 256)))
        }
        Sha512.init(sc);
        uint256 len = data.length;
        assembly {
            for { let i := 0 } lt(i, len) { i := add(i, 32) } {
                mstore(add(dp, i), mload(add(add(data, 32), i)))
            }
        }
        out = new bytes(64);
        uint256 o;
        assembly { o := add(out, 32) }
        Sha512.digest(sc, dp, len, o);
    }

    /// Absorb a 128-byte prefix once, then hash the tail with the total length.
    function prefixDigest(bytes memory prefix128, bytes memory tail) external returns (bytes memory out) {
        uint256 sc;
        uint256 pre;
        uint256 dp;
        assembly {
            sc := mload(0x40)
            mstore(0x40, add(sc, 5888))
            pre := mload(0x40)
            mstore(0x40, add(pre, 256))
            dp := mload(0x40)
            mstore(0x40, add(dp, add(mload(tail), 256)))
        }
        Sha512.init(sc);
        uint256 blk;
        assembly { blk := add(prefix128, 32) }
        Sha512.absorbBlock(sc, sc + Sha512.OFF_IV, blk, pre);
        uint256 tl = tail.length;
        assembly {
            for { let i := 0 } lt(i, tl) { i := add(i, 32) } {
                mstore(add(dp, i), mload(add(add(tail, 32), i)))
            }
        }
        out = new bytes(64);
        uint256 o;
        assembly { o := add(out, 32) }
        Sha512.hashFrom(sc, pre, dp, tl, tl + 128, o);
    }
}
