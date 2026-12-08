// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @title QantumxTerms
/// @notice Shared types, EIP-712 type hashes, reason bits and term rules for Qantumx mandate vaults.
/// @dev Every value here is mirrored in src/lib/mandate/terms.ts on the site; a test on each side pins them.
library QantumxTerms {
    /// @notice A limited permission for one delegate wallet, signed once by the vault's ML-DSA-65 key.
    /// @param delegate The only wallet allowed to use the mandate (checked as msg.sender).
    /// @param target The only contract (or address) the vault will call for this mandate.
    /// @param selector The only function selector allowed; 0x00000000 with an ETH mandate means a plain ETH send (empty data).
    /// @param token The asset counted against the limits: an ERC-20 (then target must be that token and selector
    ///        transfer(address,uint256)), or address(0) for ETH sent as call value.
    /// @param maxPerTx Largest amount one use may spend (token units / wei).
    /// @param maxPerDay Largest amount all uses together may spend in one UTC day (block.timestamp / 86400).
    /// @param validAfter First second the mandate can be used (unix time).
    /// @param validUntil Last second the mandate can be used (unix time).
    /// @param argIndex Index of one 32-byte call argument that must equal argValue; 255 = no pinned argument.
    /// @param argValue The required value of that argument (for example the only recipient allowed).
    /// @param nonce Any number chosen by the signer so identical terms can be signed twice.
    struct Mandate {
        address delegate;
        address target;
        bytes4 selector;
        address token;
        uint256 maxPerTx;
        uint256 maxPerDay;
        uint64 validAfter;
        uint64 validUntil;
        uint8 argIndex;
        bytes32 argValue;
        uint256 nonce;
    }

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("QantumxVault");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    bytes32 internal constant MANDATE_TYPEHASH = keccak256(
        "Mandate(address delegate,address target,bytes4 selector,address token,uint256 maxPerTx,uint256 maxPerDay,uint64 validAfter,uint64 validUntil,uint8 argIndex,bytes32 argValue,uint256 nonce)"
    );
    bytes32 internal constant REVOKE_TYPEHASH = keccak256("Revoke(bytes32 mandateId)");
    bytes32 internal constant REVOKE_ALL_TYPEHASH = keccak256("RevokeAll(uint32 epoch,uint256 opNonce,uint64 deadline)");
    bytes32 internal constant WITHDRAW_TYPEHASH =
        keccak256("Withdraw(address token,address to,uint256 amount,uint256 opNonce,uint64 deadline)");
    bytes32 internal constant ROTATE_TYPEHASH = keccak256("RotateKey(bytes32 newKeyHash,uint256 opNonce,uint64 deadline)");

    uint8 internal constant NO_ARG = 255;
    bytes4 internal constant TRANSFER = 0xa9059cbb; // transfer(address,uint256)

    // Mandate status.
    uint8 internal constant STATUS_NONE = 0;
    uint8 internal constant STATUS_ACTIVE = 1;
    uint8 internal constant STATUS_REVOKED = 2;
    uint8 internal constant STATUS_RENOUNCED = 3;

    // Reason bits returned by the vault's check views (0 = allowed).
    uint256 internal constant R_UNKNOWN = 1 << 0; // no such mandate on this vault
    uint256 internal constant R_REVOKED = 1 << 1; // revoked by the key, or given up by the delegate
    uint256 internal constant R_KILLED = 1 << 2; // registered before the last revoke-all
    uint256 internal constant R_NOT_DELEGATE = 1 << 3; // caller is not the mandate's delegate
    uint256 internal constant R_NOT_YET = 1 << 4; // before validAfter
    uint256 internal constant R_EXPIRED = 1 << 5; // after validUntil
    uint256 internal constant R_TARGET = 1 << 6; // call target differs from the mandate
    uint256 internal constant R_SELECTOR = 1 << 7; // function selector differs, or data is malformed for it
    uint256 internal constant R_ARG = 1 << 8; // the pinned argument differs
    uint256 internal constant R_VALUE = 1 << 9; // ETH value sent with a token mandate
    uint256 internal constant R_OVER_TX = 1 << 10; // amount above maxPerTx
    uint256 internal constant R_OVER_DAY = 1 << 11; // amount above what is left today
    uint256 internal constant R_BALANCE = 1 << 12; // the vault does not hold the amount
    uint256 internal constant R_TOKEN_TARGET = 1 << 13; // ETH mandate aimed at a token the vault holds
    uint256 internal constant R_ZERO = 1 << 14; // zero amount
    // Registration-only bits.
    uint256 internal constant R_USED = 1 << 16; // this mandate id was registered or revoked before
    uint256 internal constant R_BAD_TERMS = 1 << 17; // terms the vault refuses (see checkTerms)
    uint256 internal constant R_DENIED_SELECTOR = 1 << 18; // a token-moving or approval selector on an ETH mandate
    uint256 internal constant R_BAD_WINDOW = 1 << 19; // validUntil not after validAfter, or already over

    function hashMandate(Mandate calldata m) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                MANDATE_TYPEHASH,
                m.delegate,
                m.target,
                m.selector,
                m.token,
                m.maxPerTx,
                m.maxPerDay,
                m.validAfter,
                m.validUntil,
                m.argIndex,
                m.argValue,
                m.nonce
            )
        );
    }

    /// @notice Selectors an ETH mandate may never call: they move or approve tokens without spending ETH,
    ///         so the vault's ETH limits would not see them.
    function isDeniedSelector(bytes4 s) internal pure returns (bool) {
        return s == 0xa9059cbb // transfer(address,uint256)
            || s == 0x23b872dd // transferFrom(address,address,uint256)
            || s == 0x095ea7b3 // approve(address,uint256)
            || s == 0x39509351 // increaseAllowance(address,uint256)
            || s == 0xd505accf // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
            || s == 0xa22cb465 // setApprovalForAll(address,bool)
            || s == 0x42842e0e // safeTransferFrom(address,address,uint256)
            || s == 0xb88d4fde // safeTransferFrom(address,address,uint256,bytes)
            || s == 0xf242432a // safeTransferFrom(address,address,uint256,uint256,bytes)
            || s == 0x2eb2c2d6 // safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)
            || s == 0x4000aea0 // transferAndCall(address,uint256,bytes)
            || s == 0x1296ee62 // transferAndCall(address,uint256)
            || s == 0x9bd9bbc6 // send(address,uint256,bytes)
            || s == 0x42966c68 // burn(uint256)
            || s == 0x87517c45 // approve(address,address,uint160,uint48) (Permit2)
            || s == 0x2b67b570 // permit(address,((address,uint160,uint48,uint48),address,uint256),bytes) (Permit2)
            || s == 0x36c78516; // transferFrom(address,address,uint160,address) (Permit2)
    }
}
