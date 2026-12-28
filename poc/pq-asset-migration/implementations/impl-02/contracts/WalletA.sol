// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISlhDsaVerifier, PqStatement, ErrInvalidFields} from "./PqStatement.sol";

/// @title EIP-7702 delegate for A, with ERC-8373 pq_key_binding.v2 rotation and revocation
/// @notice No owner, no upgrade path, no modules, no recovery. All storage lives
///         in one ERC-7201 namespace at the address of A.
contract WalletA {
    bytes32 private constant STORAGE_SLOT =
        keccak256(abi.encode(uint256(keccak256("impl02.walletA.binding.v1")) - 1)) & ~bytes32(uint256(0xff));

    struct WalletAStorage {
        bool initialized;
        bool revoked;
        bytes32 bindingId;
        bytes32 keyCommitment;
        uint256 rotationIndex;
        string algorithm;
        bool hasPending;
        uint256 pendingE;
        uint256 pendingIndex;
        bytes32 pendingId;
        bytes32 pendingCommitment;
        mapping(bytes32 => bool) approvals;
        mapping(bytes32 => mapping(uint256 => bool)) usedNonce;
    }

    ISlhDsaVerifier public immutable VERIFIER;

    event BindingInitialized(bytes32 indexed bindingId, bytes32 keyCommitment);
    event BindingRotated(bytes32 indexed previousId, bytes32 indexed bindingId, bytes32 keyCommitment);
    event BindingRevoked(bytes32 indexed bindingId, bytes32 indexed revocationId);
    event ClaimExecuted(bytes32 indexed bindingId, uint256 indexed nonce, address indexed target, bytes32 payloadHash);

    error ErrNotSelf();
    error ErrAlreadyInitialized();
    error ErrInvalidStatement();
    error ErrStatementAccount();
    error ErrInvalidBindingId();
    error ErrInvalidKeyCommitment();
    error ErrInvalidAlgorithm();
    error ErrInvalidSignature();
    error ErrBindingRevoked();
    error ErrBindingMismatch();
    error ErrNonceUsed();
    error ErrExpired();
    error ErrCallFailed();
    error ErrCallReturnedFalse();
    error ErrRotationInvalidRole();
    error ErrRotationNotApproved();
    error ErrRotationPredecessorMismatch();
    error ErrRotationActivationMismatch();
    error ErrRotationIndexMismatch();
    error ErrRotationPending();
    error ErrRevocationTargetMismatch();

    constructor(ISlhDsaVerifier verifier) {
        VERIFIER = verifier;
    }

    function initialize(
        bytes calldata statement,
        bytes32 bindingId,
        bytes32 pqPublicKeyCommitment,
        string calldata algorithm,
        bytes calldata pqPublicKey,
        bytes calldata signature
    ) external {
        if (msg.sender != address(this)) revert ErrNotSelf();
        WalletAStorage storage s = _s();
        if (s.initialized) revert ErrAlreadyInitialized();
        if (PqStatement.id(statement) != bindingId) revert ErrInvalidBindingId();
        if (keccak256(bytes(algorithm)) != keccak256(bytes(PqStatement.ALGORITHM))) revert ErrInvalidAlgorithm();
        (bytes memory statedKey, address statedAccount) = PqStatement.genesisPqKey(statement);
        if (statedAccount != address(this)) revert ErrStatementAccount();
        if (PqStatement.keyCommitment(pqPublicKey) != pqPublicKeyCommitment) revert ErrInvalidKeyCommitment();
        if (keccak256(statedKey) != keccak256(pqPublicKey)) revert ErrInvalidKeyCommitment();
        if (!PqStatement.verifyPQ(VERIFIER, bindingId, pqPublicKey, signature)) revert ErrInvalidSignature();
        s.initialized = true;
        s.bindingId = bindingId;
        s.keyCommitment = pqPublicKeyCommitment;
        s.algorithm = algorithm;
        emit BindingInitialized(bindingId, pqPublicKeyCommitment);
    }

    /// Checks in order: fields, binding, nonce, expiry, key commitment, signature.
    /// The nonce is consumed before the call; a failed call reverts everything.
    function execute(bytes calldata payload, bytes calldata pqPublicKey, bytes calldata signature) external {
        WalletAStorage storage s = _s();
        _settle(s);
        (PqStatement.Payload memory p, bytes32 digest) = PqStatement.decodePayload(payload);
        if (p.operation != 1 || p.version != 1 || p.chainId != block.chainid || p.account != address(this)) {
            revert ErrInvalidFields();
        }
        (bytes32 activeId, bytes32 activeCommitment) = _active(s);
        if (p.bindingId != activeId) revert ErrBindingMismatch();
        if (s.usedNonce[activeId][p.nonce]) revert ErrNonceUsed();
        if (block.timestamp > p.expiry) revert ErrExpired();
        if (PqStatement.keyCommitment(pqPublicKey) != activeCommitment) revert ErrInvalidKeyCommitment();
        if (!PqStatement.verifyPQ(VERIFIER, digest, pqPublicKey, signature)) revert ErrInvalidSignature();

        s.usedNonce[activeId][p.nonce] = true;
        emit ClaimExecuted(activeId, p.nonce, p.target, digest);
        _call(p.target, p.value, p.callData);
    }

    /// role 1 = OLD (predecessor PQ key), role 2 = NEW (incoming PQ key).
    /// Only records an approval keyed by (active binding id, statement hash, role).
    /// It never stores a pending rotation and cannot schedule or block anything.
    function approveRotation(
        bytes calldata statement,
        bytes32 bindingId,
        uint8 role,
        bytes calldata pqPublicKey,
        bytes calldata signature
    ) external {
        if (role != 1 && role != 2) revert ErrRotationInvalidRole();
        WalletAStorage storage s = _s();
        (bytes32 activeId, bytes32 signerCommitment) =
            _checkApproval(s, statement, bindingId, role, pqPublicKey);
        if (!PqStatement.verifyPQ(VERIFIER, bindingId, pqPublicKey, signature)) revert ErrInvalidSignature();
        s.approvals[_approvalKey(activeId, bindingId, role)] = true;
    }

    function _checkApproval(
        WalletAStorage storage s,
        bytes calldata statement,
        bytes32 bindingId,
        uint8 role,
        bytes calldata pqPublicKey
    ) private view returns (bytes32 activeId, bytes32 signerCommitment) {
        (bytes32 currentId, bytes32 currentCommitment) = _active(s);
        if (PqStatement.id(statement) != bindingId) revert ErrInvalidBindingId();
        PqStatement.Rotation memory r = PqStatement.rotationFields(statement);
        if (r.statedAccount != address(this)) revert ErrStatementAccount();
        if (r.predecessor != currentId) revert ErrRotationPredecessorMismatch();
        if (r.index != (s.hasPending && block.timestamp >= s.pendingE ? s.pendingIndex : s.rotationIndex) + 1) {
            revert ErrRotationIndexMismatch();
        }
        if (r.activatedAt <= block.timestamp) revert ErrRotationActivationMismatch();
        signerCommitment = role == 1 ? currentCommitment : r.commitment;
        if (PqStatement.keyCommitment(pqPublicKey) != signerCommitment) revert ErrInvalidKeyCommitment();
        activeId = currentId;
    }

    /// Third transaction of the three-transaction rotation. No signature check here.
    /// Parses the statement again and stores the pending rotation only when both
    /// approvals exist for the current active binding and E is still in the future.
    function applyRotation(bytes calldata statement) external {
        WalletAStorage storage s = _s();
        _settle(s);
        (bytes32 activeId, ) = _active(s);
        if (s.hasPending) revert ErrRotationPending();
        bytes32 bindingId = PqStatement.id(statement);
        PqStatement.Rotation memory r = PqStatement.rotationFields(statement);
        if (r.statedAccount != address(this)) revert ErrStatementAccount();
        if (r.predecessor != activeId) revert ErrRotationPredecessorMismatch();
        if (r.index != s.rotationIndex + 1) revert ErrRotationIndexMismatch();
        if (r.activatedAt <= block.timestamp) revert ErrRotationActivationMismatch();
        bytes32 oldKey = _approvalKey(activeId, bindingId, 1);
        bytes32 newKey = _approvalKey(activeId, bindingId, 2);
        if (!s.approvals[oldKey] || !s.approvals[newKey]) revert ErrRotationNotApproved();
        delete s.approvals[oldKey];
        delete s.approvals[newKey];
        s.hasPending = true;
        s.pendingId = bindingId;
        s.pendingE = r.activatedAt;
        s.pendingIndex = r.index;
        s.pendingCommitment = r.commitment;
        emit BindingRotated(activeId, bindingId, r.commitment);
    }

    function revoke(
        bytes calldata statement,
        bytes32 revocationId,
        bytes calldata pqPublicKey,
        bytes calldata signature
    ) external {
        WalletAStorage storage s = _s();
        _settle(s);
        (bytes32 activeId, bytes32 activeCommitment) = _active(s);
        if (PqStatement.id(statement) != revocationId) revert ErrInvalidBindingId();
        (bytes32 target, address statedAccount) = PqStatement.revocationTarget(statement);
        if (statedAccount != address(this)) revert ErrStatementAccount();
        if (target != activeId) revert ErrRevocationTargetMismatch();
        if (PqStatement.keyCommitment(pqPublicKey) != activeCommitment) revert ErrInvalidKeyCommitment();
        if (!PqStatement.verifyPQ(VERIFIER, revocationId, pqPublicKey, signature)) revert ErrInvalidSignature();
        s.revoked = true;
        s.hasPending = false;
        emit BindingRevoked(activeId, revocationId);
    }

    function activeBindingId() external view returns (bytes32) {
        (bytes32 activeId, ) = _active(_s());
        return activeId;
    }

    function keyCommitment() external view returns (bytes32) {
        (, bytes32 activeCommitment) = _active(_s());
        return activeCommitment;
    }

    function rotationIndex() external view returns (uint256) {
        return _s().rotationIndex;
    }

    function algorithm() external view returns (string memory) {
        return _s().algorithm;
    }

    function isRevoked() external view returns (bool) {
        return _s().revoked;
    }

    function usedNonce(bytes32 id, uint256 nonce) external view returns (bool) {
        return _s().usedNonce[id][nonce];
    }

    function scheduledActivation() external view returns (uint256 e, bytes32 id, bytes32 commitment, bool pending) {
        WalletAStorage storage s = _s();
        return (s.pendingE, s.pendingId, s.pendingCommitment, s.hasPending);
    }

    /// Settle an activated rotation on the first state-changing call after E.
    function _settle(WalletAStorage storage s) private {
        if (s.hasPending && block.timestamp >= s.pendingE) {
            s.bindingId = s.pendingId;
            s.keyCommitment = s.pendingCommitment;
            s.rotationIndex = s.pendingIndex;
            s.hasPending = false;
        }
    }

    function _active(WalletAStorage storage s) private view returns (bytes32 id, bytes32 commitment) {
        if (s.revoked || !s.initialized) revert ErrBindingRevoked();
        if (s.hasPending && block.timestamp >= s.pendingE) return (s.pendingId, s.pendingCommitment);
        return (s.bindingId, s.keyCommitment);
    }

    function _approvalKey(bytes32 activeId, bytes32 statementHash, uint8 role) private pure returns (bytes32) {
        return keccak256(abi.encode(activeId, statementHash, role));
    }

    function _call(address target, uint256 value, bytes memory data) private {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert ErrCallFailed();
        // A single 32-byte zero return is a false bool result (e.g. ERC-20);
        // non-zero words include true and non-bool return values such as an address.
        if (ret.length == 32) {
            uint256 v;
            assembly { v := mload(add(ret, 32)) }
            if (v == 0) revert ErrCallReturnedFalse();
        }
    }

    function _s() private pure returns (WalletAStorage storage s) {
        bytes32 slot = STORAGE_SLOT;
        assembly { s.slot := slot }
    }
}
