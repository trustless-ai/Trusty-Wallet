// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISlhDsaVerifier, PqStatement, ErrInvalidFields} from "./PqStatement.sol";

/// @title Child Pod B, authorized only by its immutable PQ key commitment
/// @notice No owner, no upgrade path, no modules, no recovery, no continuing
///         control by A or the factory. Same payload format as A with its own nonce.
contract PodB {
    ISlhDsaVerifier public immutable VERIFIER;
    bytes32 public immutable BINDING_ID;
    bytes32 public immutable KEY_COMMITMENT;
    string public constant ALGORITHM = PqStatement.ALGORITHM;

    event ClaimExecuted(bytes32 indexed bindingId, uint256 indexed nonce, address indexed target, bytes32 payloadHash);

    error ErrBindingMismatch();
    error ErrNonceUsed();
    error ErrExpired();
    error ErrInvalidKeyCommitment();
    error ErrInvalidSignature();
    error ErrCallFailed();
    error ErrCallReturnedFalse();

    mapping(uint256 => bool) public usedNonce;

    constructor(ISlhDsaVerifier verifier, bytes32 bindingId, bytes32 keyCommitment) {
        VERIFIER = verifier;
        BINDING_ID = bindingId;
        KEY_COMMITMENT = keyCommitment;
    }

    /// Checks in order: fields, binding, nonce, expiry, key commitment, signature.
    function execute(bytes calldata payload, bytes calldata pqPublicKey, bytes calldata signature) external {
        (PqStatement.Payload memory p, bytes32 digest) = PqStatement.decodePayload(payload);
        if (p.operation != 1 || p.version != 1 || p.chainId != block.chainid || p.account != address(this)) {
            revert ErrInvalidFields();
        }
        if (p.bindingId != BINDING_ID) revert ErrBindingMismatch();
        if (usedNonce[p.nonce]) revert ErrNonceUsed();
        if (block.timestamp > p.expiry) revert ErrExpired();
        if (PqStatement.keyCommitment(pqPublicKey) != KEY_COMMITMENT) revert ErrInvalidKeyCommitment();
        if (!PqStatement.verifyPQ(VERIFIER, digest, pqPublicKey, signature)) revert ErrInvalidSignature();

        usedNonce[p.nonce] = true;
        emit ClaimExecuted(BINDING_ID, p.nonce, p.target, digest);
        (bool ok, bytes memory ret) = p.target.call{value: p.value}(p.callData);
        if (!ok) revert ErrCallFailed();
        if (ret.length == 32) {
            uint256 v;
            assembly { v := mload(add(ret, 32)) }
            if (v == 0) revert ErrCallReturnedFalse();
        }
    }
}
