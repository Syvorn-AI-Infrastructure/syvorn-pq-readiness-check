// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ClassicVault {
    bytes32 public DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;

    function permit(address owner, uint256 value, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(DOMAIN_SEPARATOR, owner, value, nonces[owner]++));
        require(ecrecover(digest, v, r, s) == owner, "bad signature");
    }
}
