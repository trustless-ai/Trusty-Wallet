// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISlhDsaVerifier} from "./PqStatement.sol";
import {PodB} from "./PodB.sol";

/// @title Deploys and initializes B atomically via CREATE2, then keeps no control
contract PodFactory {
    ISlhDsaVerifier public immutable VERIFIER;

    event PodCreated(address indexed account, address indexed pod, bytes32 indexed bindingId, bytes32 keyCommitment);

    constructor(ISlhDsaVerifier verifier) {
        VERIFIER = verifier;
    }

    function salt(bytes32 bindingId, bytes32 keyCommitment) public pure returns (bytes32) {
        return keccak256(abi.encode(bindingId, keyCommitment));
    }

    function initCode(bytes32 bindingId, bytes32 keyCommitment) public view returns (bytes memory) {
        return abi.encodePacked(type(PodB).creationCode, abi.encode(VERIFIER, bindingId, keyCommitment));
    }

    /// Deterministic address for the genuine PodB with these immutables.
    function podAddress(bytes32 bindingId, bytes32 keyCommitment) public view returns (address) {
        return address(uint160(uint256(keccak256(
            abi.encodePacked(bytes1(0xff), address(this), salt(bindingId, keyCommitment),
                keccak256(initCode(bindingId, keyCommitment)))
        ))));
    }

    /// If the deterministic Pod already exists, return it without a second event.
    /// Its immutables are fixed by bindingId and keyCommitment, so front-running
    /// deployment cannot give anyone control or block A's migration.
    function createPod(bytes32 bindingId, bytes32 keyCommitment) external returns (address pod) {
        pod = podAddress(bindingId, keyCommitment);
        if (pod.code.length > 0) return pod;
        pod = address(new PodB{salt: salt(bindingId, keyCommitment)}(VERIFIER, bindingId, keyCommitment));
        emit PodCreated(msg.sender, pod, bindingId, keyCommitment);
    }
}
