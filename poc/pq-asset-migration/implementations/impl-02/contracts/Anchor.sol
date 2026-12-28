// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title Minimal ERC-8373 anchoring contract for the local fixture
contract Anchor {
    event Anchored(bytes32 indexed digest, address indexed sender);

    function anchor(bytes32 digest) external {
        emit Anchored(digest, msg.sender);
    }
}
