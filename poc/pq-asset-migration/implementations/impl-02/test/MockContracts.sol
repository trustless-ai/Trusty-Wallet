// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Test fixture only: a mock Pod that claims a key commitment and a verifier.
contract MockPod {
    bytes32 public KEY_COMMITMENT;
    bytes32 public BINDING_ID;
    address public VERIFIER;
    constructor(bytes32 commitment, bytes32 binding, address verifier) {
        KEY_COMMITMENT = commitment;
        BINDING_ID = binding;
        VERIFIER = verifier;
    }
}

/// Test fixture only: ERC-20 whose transferFrom returns false without reverting.
contract MockFalseToken {
    function transferFrom(address, address, uint256) external pure returns (bool) {
        return false;
    }
    function balanceOf(address) external pure returns (uint256) { return 0; }
    function allowance(address, address) external pure returns (uint256) { return 0; }
}

/// Test fixture only: simulates a relayer freshness gate for synchronization gap branches.
/// When fresh is false the call is refused before A is reached. When fresh is true the
/// exact signed payload is forwarded to A unchanged and any revert is bubbled back.
contract SyncGate {
    address public immutable ACCOUNT;
    bytes32 public effectiveBindingId;
    bool public fresh;

    error ErrFreshnessUnavailable();

    event SyncState(bytes32 effectiveBindingId, bool fresh);

    constructor(address account) {
        ACCOUNT = account;
    }

    function setSync(bytes32 effective, bool isFresh) external {
        effectiveBindingId = effective;
        fresh = isFresh;
        emit SyncState(effective, isFresh);
    }

    function execute(bytes calldata payload, bytes calldata pqPublicKey, bytes calldata signature) external {
        if (!fresh) revert ErrFreshnessUnavailable();
        (bool ok, bytes memory ret) = ACCOUNT.call(
            abi.encodeWithSignature("execute(bytes,bytes,bytes)", payload, pqPublicKey, signature)
        );
        if (!ok) {
            assembly { revert(add(ret, 32), mload(ret)) }
        }
    }
}
