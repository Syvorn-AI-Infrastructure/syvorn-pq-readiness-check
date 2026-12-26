// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IVerifier {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

contract MigrationReadyAccount is UUPSUpgradeable {
    IVerifier public signatureVerifier;
    TimelockController public timelockController;
    uint256 public constant TIMELOCK = 48 hours;
    uint256 public threshold = 3;
    function checkSignatures() external {}
    function _authorizeUpgrade(address) internal override {}
}
