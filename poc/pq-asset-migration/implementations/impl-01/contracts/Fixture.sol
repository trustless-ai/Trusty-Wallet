// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

contract Collectible is ERC721 {
    constructor(address holder) ERC721("Collectible", "NFT") {
        _mint(holder, 42);
    }
}

contract Token is ERC20Permit {
    constructor(address alice, address bob) ERC20("Fixture", "FIX") ERC20Permit("Fixture") {
        _mint(alice, 100);
        _mint(bob, 100);
        _mint(msg.sender, 100);
    }

    function decimals() public pure override returns (uint8) {
        return 0;
    }
}

// Local fixture only. Each ML-DSA key has a distinct secp256k1 stand-in.
// The JS runner checks the real detached signatures. The EVM does NOT.
contract MockKeys {
    bytes32 public immutable k1;
    bytes32 public immutable k2;
    address immutable signer1;
    address immutable signer2;

    constructor(bytes32 first, bytes32 second, address s1, address s2) {
        k1 = first;
        k2 = second;
        signer1 = s1;
        signer2 = s2;
    }

    function check(bytes32 key, bytes32 digest, bytes calldata sig) external view {
        require(key == k1 || key == k2, "unknown key");
        require(ECDSA.recover(digest, sig) == (key == k1 ? signer1 : signer2), "signature");
    }
}

// Fixed ASCII fields, sorted keys, no optional fields beyond this fixture.
library Statements {
    function commitment(string calldata pub) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("ML-DSA-65:", pub));
    }

    function subject(address account) internal pure returns (string memory) {
        return string.concat(',"secp256k1_pubkey":"', Strings.toHexString(account), '"}');
    }

    function rawId(bytes32 id) internal pure returns (string memory) {
        bytes memory h = bytes(Strings.toHexString(uint256(id), 32));
        bytes memory out = new bytes(64);
        for (uint256 i; i < 64; ++i) {
            out[i] = h[i + 2];
        }
        return string(out);
    }

    function genesis(address account, string calldata pub) internal pure returns (bytes memory) {
        return abi.encodePacked(
            '{"algorithm":"ML-DSA-65","pq_pubkey":"', pub, '","schema":"trusty.pq_key_binding.v1"', subject(account)
        );
    }

    function rotation(bytes32 previous, string calldata pub, uint256 at) internal view returns (bytes memory) {
        return abi.encodePacked(
            '{"activated_at":',
            Strings.toString(at),
            ',"algorithm":"ML-DSA-65","pq_pubkey":"',
            pub,
            '","predecessor_content_address":"',
            rawId(previous),
            '","rotation_index":1,"schema":"trusty.pq_key_binding.v1"',
            subject(address(this))
        );
    }

    function revocation(bytes32 previous) internal view returns (bytes memory) {
        return abi.encodePacked(
            '{"revokes_content_address":"',
            rawId(previous),
            '","schema":"trusty.pq_key_revocation.v1"',
            subject(address(this))
        );
    }
}

contract GenesisAnchor {
    MockKeys public immutable keys;
    mapping(address => bytes32) public genesis;
    mapping(address => bytes32) public commitment;
    event Anchored(address indexed account, bytes32 indexed id);

    constructor(MockKeys verifier) {
        keys = verifier;
    }

    function bind(string calldata pub, bytes calldata proof) external {
        require(genesis[msg.sender] == 0, "second genesis");
        require(msg.sender == tx.origin && msg.sender.code.length == 0, "direct EOA");
        bytes32 id = sha256(Statements.genesis(msg.sender, pub));
        bytes32 key = Statements.commitment(pub);
        keys.check(key, id, proof);
        genesis[msg.sender] = id;
        commitment[msg.sender] = key;
        emit Anchored(msg.sender, id);
    }
}

struct Call {
    bytes32 id;
    address target;
    uint256 value;
    bytes data;
    uint256 nonce;
    uint256 expiry;
}

abstract contract Executor {
    Token public immutable token;
    MockKeys public immutable keys;
    mapping(bytes32 => uint256) public next;
    event ClaimExecuted(bytes32 indexed bindingId, uint256 indexed nonce, address indexed target, bytes32 payloadHash);

    constructor(MockKeys verifier, Token asset) {
        keys = verifier;
        token = asset;
    }
    function active() public view virtual returns (bytes32, bytes32);

    function execute(Call calldata c, bytes calldata sig) external returns (bytes memory) {
        (bytes32 id, bytes32 key) = active();
        require(id != 0 && id == c.id, "binding");
        require(block.timestamp <= c.expiry, "expired");
        require(c.nonce == next[id], "nonce");
        bytes32 digest = keccak256(
            abi.encode("Trusty.Call.v1", block.chainid, address(this), id, c.target, c.value, c.data, c.nonce, c.expiry)
        );
        keys.check(key, digest, sig);
        next[id]++;
        (bool ok, bytes memory result) = c.target.call{value: c.value}(c.data);
        require(ok, "call failed");
        // ERC-721 shares the transferFrom selector but returns no boolean.
        // Only the configured inventory token has this return-value policy.
        if (
            c.target == address(token)
                && (bytes4(c.data) == ERC20.transferFrom.selector || bytes4(c.data) == ERC20.transfer.selector)
        ) {
            require(result.length == 32 && abi.decode(result, (bool)), "token failed");
        }
        emit ClaimExecuted(id, c.nonce, c.target, digest);
        return result;
    }
}

contract Pod is Executor {
    bytes32 public immutable initialId;
    bytes32 public immutable initialKey;

    constructor(MockKeys verifier, Token asset, bytes32 id, bytes32 key) Executor(verifier, asset) {
        initialId = id;
        initialKey = key;
    }

    function active() public view override returns (bytes32, bytes32) {
        return (initialId, initialKey);
    }
}

contract Factory {
    event PodCreated(address indexed account, address indexed pod, bytes32 indexed bindingId, bytes32 keyCommitment);

    function create(MockKeys keys, Token asset, bytes32 id, bytes32 key) external returns (Pod pod) {
        pod = new Pod(keys, asset, id, key);
        emit PodCreated(msg.sender, address(pod), id, key);
    }
}

// Delegated at A. One genesis, at most one scheduled rotation and one revocation.
contract Account is Executor {
    GenesisAnchor public immutable anchor;
    Factory public immutable factory;
    bytes32 public initialId;
    bytes32 public initialKey;
    bytes32 public rotatedId;
    uint256 public activation;
    bool public revoked;
    Pod public pod;
    bool public migrated;

    event BindingInitialized(bytes32 indexed bindingId, bytes32 keyCommitment);
    event BindingRotated(bytes32 indexed previousId, bytes32 indexed bindingId, bytes32 keyCommitment);
    event BindingRevoked(bytes32 indexed bindingId, bytes32 indexed revocationId);
    event UpdateAnchored(bytes32 indexed id);

    constructor(GenesisAnchor registry, Factory maker, Token asset) Executor(registry.keys(), asset) {
        anchor = registry;
        factory = maker;
    }

    function initialize() external {
        require(msg.sender == address(this) && tx.origin == address(this), "self only");
        require(initialId == 0, "initialized");
        initialId = anchor.genesis(address(this));
        initialKey = anchor.commitment(address(this));
        require(initialId != 0 && initialKey == keys.k1(), "genesis");
        emit BindingInitialized(initialId, initialKey);
    }

    function active() public view override returns (bytes32, bytes32) {
        require(initialId != 0 && !revoked, "inactive");
        require(anchor.genesis(address(this)) == initialId, "out of sync");
        if (rotatedId != 0 && block.timestamp >= activation) return (rotatedId, keys.k2());
        return (initialId, initialKey);
    }

    function createPod() external {
        require(address(pod) == address(0), "created");
        (bytes32 id, bytes32 key) = active();
        require(id == initialId, "wrong genesis");
        pod = factory.create(keys, token, id, key);
    }

    function migrate() external {
        require(!migrated && address(pod) != address(0), "not ready");
        active();
        (bytes32 id, bytes32 key) = pod.active();
        require(id == initialId && key == initialKey && pod.keys() == keys && pod.token() == token, "bad pod");
        require(token.balanceOf(address(this)) == 100 && token.balanceOf(address(pod)) == 0, "inventory");
        migrated = true;
        require(token.transfer(address(pod), 100) && token.balanceOf(address(pod)) == 100, "transfer");
    }

    function rotate(string calldata pub, uint256 at, bytes calldata continuity, bytes calldata possession) external {
        (bytes32 old, bytes32 key) = active();
        require(rotatedId == 0 && at >= block.timestamp, "schedule");
        require(Statements.commitment(pub) == keys.k2(), "wrong key");
        bytes32 id = sha256(Statements.rotation(old, pub, at));
        keys.check(key, id, continuity);
        keys.check(keys.k2(), id, possession);
        rotatedId = id;
        activation = at;
        emit UpdateAnchored(id);
        emit BindingRotated(old, id, keys.k2());
    }

    function revoke(bytes calldata sig) external {
        (bytes32 id, bytes32 key) = active();
        require(rotatedId == 0 || id == rotatedId, "pending");
        bytes32 revocation = sha256(Statements.revocation(id));
        keys.check(key, revocation, sig);
        revoked = true;
        emit UpdateAnchored(revocation);
        emit BindingRevoked(id, revocation);
    }
}
