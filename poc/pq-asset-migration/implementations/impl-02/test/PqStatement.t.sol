// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {TestBase} from "./TestBase.sol";
import {PqStatement, ErrStatementFields} from "../contracts/PqStatement.sol";

contract PqHarness {
    function callGenesis(bytes calldata st) external pure returns (bytes memory key, address statedAccount) {
        return PqStatement.genesisPqKey(st);
    }
}

contract PqStatementTest is TestBase {
    function test_rejectBadBoundAtDigits() public {
        PqHarness h = new PqHarness();
        // Same canonical 296-byte genesis template, but bound_at has a non-digit.
        bytes memory st = bytes(
            '{"algorithm":"SLH-DSA-SHA2-192s","bound_at":17984330a0,"pq_pubkey":"'
            '222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222'
            '","profile":"pq_key_binding.v2","schema":"impl02.pq_key_binding.v2","secp256k1_pubkey":"0x'
            '1111111111111111111111111111111111111111'
            '"}'
        );
        assertEqUint(st.length, 296, "canonical length");
        try h.callGenesis(st) {
            revert("expected ErrStatementFields");
        } catch (bytes memory reason) {
            assertEq(keccak256(reason), keccak256(abi.encodeWithSelector(ErrStatementFields.selector)),
                "bad bound_at digits");
        }
    }
}
