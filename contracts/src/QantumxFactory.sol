// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IMLDSAVerifier} from "mldsa-solidity/IMLDSAVerifier.sol";
import {QantumxVault} from "./QantumxVault.sol";

/// @title QantumxFactory
/// @notice Creates QantumxVault contracts and keeps a public index (vaults per key, the vault of each mandate
///         id, mandates per delegate through events). It has no owner and no power over any vault: it cannot
///         move funds, register, revoke or pause anything.
contract QantumxFactory {
    /// @notice The ML-DSA verifier every vault from this factory uses (fixed at deployment).
    IMLDSAVerifier public immutable VERIFIER;
    /// @notice The MLDSAKeyFactory the verifier reads precomputed key data from (shown for convenience).
    address public immutable KEY_FACTORY;

    mapping(address => bool) public isVault;
    mapping(bytes32 => address) public vaultOfMandate;
    address[] public vaults;
    mapping(bytes32 => address[]) internal _vaultsOfKey;

    event VaultCreated(address indexed vault, bytes32 indexed keyHash, address indexed creator, bytes32 salt);
    event MandateIndexed(bytes32 indexed mandateId, address indexed vault, address indexed delegate);
    event KeyRotated(address indexed vault, bytes32 indexed oldKeyHash, bytes32 indexed newKeyHash);

    error NotVault();
    error BadKey();

    constructor(IMLDSAVerifier verifier, address keyFactory) {
        VERIFIER = verifier;
        KEY_FACTORY = keyFactory;
    }

    /// @notice Deploy a vault controlled by `publicKey` (ML-DSA-65, 1,952 bytes). The address depends only on
    ///         this factory, the key and `salt`, so anyone deploying the same pair gets the same vault.
    function createVault(bytes calldata publicKey, bytes32 salt) external returns (address vault) {
        if (publicKey.length != 1952) revert BadKey();
        bytes32 keyHash = keccak256(publicKey);
        vault = address(new QantumxVault{salt: _salt(keyHash, salt)}(VERIFIER, publicKey));
        isVault[vault] = true;
        vaults.push(vault);
        _vaultsOfKey[keyHash].push(vault);
        emit VaultCreated(vault, keyHash, msg.sender, salt);
    }

    /// @notice The address createVault(publicKey, salt) deploys to.
    function predictVault(bytes calldata publicKey, bytes32 salt) external view returns (address) {
        bytes32 initHash = keccak256(abi.encodePacked(type(QantumxVault).creationCode, abi.encode(VERIFIER, publicKey)));
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt(keccak256(publicKey), salt), initHash))))
        );
    }

    /// @notice Called by a vault when a mandate is registered (index only).
    function noteMandate(bytes32 mandateId, address delegate) external {
        if (!isVault[msg.sender]) revert NotVault();
        vaultOfMandate[mandateId] = msg.sender;
        emit MandateIndexed(mandateId, msg.sender, delegate);
    }

    /// @notice Called by a vault when its key changes (index only).
    function noteRotation(bytes32 oldKeyHash, bytes32 newKeyHash) external {
        if (!isVault[msg.sender]) revert NotVault();
        _vaultsOfKey[newKeyHash].push(msg.sender);
        emit KeyRotated(msg.sender, oldKeyHash, newKeyHash);
    }

    function vaultCount() external view returns (uint256) {
        return vaults.length;
    }

    /// @notice Vaults created for `keyHash` or rotated to it (a vault that rotated away stays listed under
    ///         its old key too; check vault.keyHash()).
    function vaultsOfKey(bytes32 keyHash) external view returns (address[] memory) {
        return _vaultsOfKey[keyHash];
    }

    function _salt(bytes32 keyHash, bytes32 salt) internal pure returns (bytes32) {
        return keccak256(abi.encode(keyHash, salt));
    }
}
