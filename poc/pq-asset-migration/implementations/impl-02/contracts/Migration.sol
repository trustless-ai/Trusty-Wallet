// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISlhDsaVerifier} from "./PqStatement.sol";
import {PodB} from "./PodB.sol";
import {PodFactory} from "./PodFactory.sol";

interface ITestToken {
    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

/// @title Moves the declared inventory from A to B after proving B's code and key
/// @notice PodB immutables change its runtime code hash per instance, so the exact
///         deployment is proven by the factory's CREATE2 address plus the verifier,
///         binding id and key commitment read from the deployed Pod.
contract Migration {
    PodFactory public immutable FACTORY;
    ISlhDsaVerifier public immutable VERIFIER;

    event Migrated(
        address indexed account,
        address indexed pod,
        address indexed token,
        uint256 amount,
        bytes32 bindingId,
        bytes32 keyCommitment
    );

    error ErrWrongPod();
    error ErrWrongVerifier();
    error ErrWrongBinding();
    error ErrWrongKeyCommitment();
    error ErrTransferFailed();

    constructor(PodFactory factory, ISlhDsaVerifier verifier) {
        FACTORY = factory;
        VERIFIER = verifier;
    }

    function migrate(
        address token,
        address pod,
        bytes32 bindingId,
        bytes32 keyCommitment,
        uint256 amount
    ) external {
        if (pod != FACTORY.podAddress(bindingId, keyCommitment) || pod.code.length == 0) revert ErrWrongPod();
        PodB installed = PodB(pod);
        if (installed.VERIFIER() != VERIFIER) revert ErrWrongVerifier();
        if (installed.BINDING_ID() != bindingId) revert ErrWrongBinding();
        if (installed.KEY_COMMITMENT() != keyCommitment) revert ErrWrongKeyCommitment();
        if (!ITestToken(token).transferFrom(msg.sender, pod, amount)) revert ErrTransferFailed();
        emit Migrated(msg.sender, pod, token, amount, bindingId, keyCommitment);
    }
}
