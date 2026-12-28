// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Minimal cheatcode interface. Only file reads and hex parsing are used, no ffi.
interface Vm {
    function readFile(string calldata path) external view returns (string memory);
    function parseBytes(string calldata data) external pure returns (bytes memory);
}

/// Small test base in place of forge-std. Failing checks revert with a message.
abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function assertTrue(bool condition, string memory message) internal pure {
        if (!condition) revert(string.concat("assert failed: ", message));
    }

    function assertEq(bytes32 a, bytes32 b, string memory message) internal pure {
        if (a != b) revert(string.concat("assert failed: ", message));
    }

    function assertEqUint(uint256 a, uint256 b, string memory message) internal pure {
        if (a != b) revert(string.concat("assert failed: ", message));
    }

    function readHex(string memory name) internal view returns (bytes memory) {
        return vm.parseBytes(vm.readFile(string.concat("./test/fixtures/", name)));
    }
}
