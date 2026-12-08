// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {IMLDSAVerifier, ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAPublicKeys} from "mldsa-solidity/MLDSAPublicKeys.sol";
import {QantumxTerms} from "./QantumxTerms.sol";

interface IQantumxIndex {
    function noteMandate(bytes32 mandateId, address delegate) external;
    function noteRotation(bytes32 oldKeyHash, bytes32 newKeyHash) external;
}

interface IERC20Min {
    function balanceOf(address) external view returns (uint256);
}

/// @title QantumxVault
/// @notice Holds ETH and ERC-20 tokens for one ML-DSA-65 key and lets other wallets ("delegates") spend them
///         only inside mandates that key has signed: one target, one function, one asset, a per-use cap, a
///         per-UTC-day cap and a time window.
/// @dev Authority model (complete list):
///      - The ML-DSA-65 key (FIPS 204, pure, empty context) is the only authority. Its signature over an
///        EIP-712 digest is verified in this contract (through an immutable MLDSAVerifier) for: registering a
///        mandate, revoking one, revoking all, withdrawing, and rotating the key. Anyone may submit a signed
///        operation; the submitter only pays gas.
///      - A delegate's ordinary wallet key (msg.sender) can only call execute() inside its own mandate's limits,
///        and renounce() its own mandate.
///      - There is no owner address, no admin, no pause, no proxy and no upgrade path. The factory that created
///        the vault keeps an index and has no power over it.
contract QantumxVault {
    using QantumxTerms for QantumxTerms.Mandate;

    struct MandateState {
        uint8 status; // QantumxTerms.STATUS_*
        uint32 epoch; // revoke-all epoch at registration
        uint64 registeredAt;
        uint64 day; // UTC day of spentToday
        uint32 uses;
        uint256 spentToday;
        uint256 spentTotal;
    }

    IMLDSAVerifier public immutable VERIFIER;
    IQantumxIndex public immutable FACTORY;

    /// @notice Data contract holding the current ML-DSA-65 public key as code (see MLDSAPublicKeys).
    address public keyPointer;
    /// @notice keccak256 of the current public key.
    bytes32 public keyHash;
    /// @notice Sequence number of signed withdraw / revoke-all / rotate operations (each signature works once).
    uint256 public opNonce;
    /// @notice Revoke-all counter: mandates registered under an older epoch are dead.
    uint32 public epoch;

    mapping(bytes32 => QantumxTerms.Mandate) internal _terms;
    mapping(bytes32 => MandateState) internal _state;
    bytes32[] public mandateIds;

    uint256 private _lock = 1;

    event Deposited(address indexed token, address indexed from, uint256 amount);
    event MandateRegistered(
        bytes32 indexed mandateId,
        address indexed delegate,
        address indexed target,
        address token,
        bytes4 selector,
        uint256 maxPerTx,
        uint256 maxPerDay,
        uint64 validAfter,
        uint64 validUntil,
        uint32 epoch
    );
    event MandateUsed(
        bytes32 indexed mandateId,
        address indexed delegate,
        address indexed target,
        address token,
        uint256 amount,
        uint64 day,
        uint256 spentToday,
        uint256 leftToday
    );
    event MandateRevoked(bytes32 indexed mandateId, bool beforeRegistration);
    event MandateRenounced(bytes32 indexed mandateId, address indexed delegate);
    event AllRevoked(uint32 newEpoch, uint256 opNonce);
    event Withdrawn(address indexed token, address indexed to, uint256 amount, uint256 opNonce);
    event KeyRotated(bytes32 indexed oldKeyHash, bytes32 indexed newKeyHash, address keyPointer, uint256 opNonce);

    error BadSignature();
    error BadKey();
    error Locked();
    error Refused(uint256 reasons);
    error Expired();
    error AlreadyRevoked();
    error NotDelegate();
    error CallFailed(bytes returndata);
    error OverSpent();
    error ZeroAddress();

    modifier nonReentrant() {
        if (_lock != 1) revert Locked();
        _lock = 2;
        _;
        _lock = 1;
    }

    /// @param verifier The ML-DSA verifier this vault will use forever (no setter exists).
    /// @param initialKey The ML-DSA-65 public key (1,952 bytes) that controls the vault.
    constructor(IMLDSAVerifier verifier, bytes memory initialKey) {
        if (initialKey.length != 1952) revert BadKey();
        VERIFIER = verifier;
        FACTORY = IQantumxIndex(msg.sender);
        keyPointer = MLDSAPublicKeys.store(initialKey);
        keyHash = keccak256(initialKey);
    }

    receive() external payable {
        emit Deposited(address(0), msg.sender, msg.value);
    }

    /// @notice Pull `amount` of an ERC-20 from the caller (after approve). Records what actually arrived.
    function deposit(address token, uint256 amount) external nonReentrant {
        uint256 before = IERC20Min(token).balanceOf(address(this));
        _callToken(token, abi.encodeWithSelector(0x23b872dd, msg.sender, address(this), amount));
        uint256 received = IERC20Min(token).balanceOf(address(this)) - before;
        emit Deposited(token, msg.sender, received);
    }

    // ------------------------------------------------------------------ EIP-712

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                QantumxTerms.DOMAIN_TYPEHASH, QantumxTerms.NAME_HASH, QantumxTerms.VERSION_HASH, block.chainid, address(this)
            )
        );
    }

    function _typed(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice The mandate id = the EIP-712 digest the key signs to register it (unique per vault and chain).
    function mandateIdOf(QantumxTerms.Mandate calldata m) public view returns (bytes32) {
        return _typed(m.hashMandate());
    }

    function revokeDigest(bytes32 mandateId) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(QantumxTerms.REVOKE_TYPEHASH, mandateId)));
    }

    function revokeAllDigest(uint64 deadline) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(QantumxTerms.REVOKE_ALL_TYPEHASH, epoch, opNonce, deadline)));
    }

    function withdrawDigest(address token, address to, uint256 amount, uint64 deadline) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(QantumxTerms.WITHDRAW_TYPEHASH, token, to, amount, opNonce, deadline)));
    }

    function rotateDigest(bytes32 newKeyHash, uint64 deadline) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(QantumxTerms.ROTATE_TYPEHASH, newKeyHash, opNonce, deadline)));
    }

    /// @notice The current public key (read from its data contract).
    function publicKey() public view returns (bytes memory) {
        return MLDSAPublicKeys.load(keyPointer);
    }

    /// @notice True when `signature` is a valid ML-DSA-65 signature of `digest` by the current key.
    function isValidKeySignature(bytes32 digest, bytes calldata signature) public view returns (bool) {
        return VERIFIER.verify(ML_DSA_65, publicKey(), abi.encodePacked(digest), signature);
    }

    function _requireKey(bytes32 digest, bytes calldata signature) internal view {
        if (!isValidKeySignature(digest, signature)) revert BadSignature();
    }

    // ------------------------------------------------------------------ key operations (ML-DSA signed)

    /// @notice Register a mandate the key signed. Anyone holding the signed mandate may submit it.
    function registerMandate(QantumxTerms.Mandate calldata m, bytes calldata signature)
        external
        nonReentrant
        returns (bytes32 mandateId)
    {
        mandateId = mandateIdOf(m);
        uint256 reasons = _checkRegister(m, mandateId);
        if (reasons != 0) revert Refused(reasons);
        _requireKey(mandateId, signature);
        _terms[mandateId] = m;
        _state[mandateId] = MandateState({
            status: QantumxTerms.STATUS_ACTIVE,
            epoch: epoch,
            registeredAt: uint64(block.timestamp),
            day: 0,
            uses: 0,
            spentToday: 0,
            spentTotal: 0
        });
        mandateIds.push(mandateId);
        emit MandateRegistered(
            mandateId, m.delegate, m.target, m.token, m.selector, m.maxPerTx, m.maxPerDay, m.validAfter, m.validUntil, epoch
        );
        FACTORY.noteMandate(mandateId, m.delegate);
    }

    /// @notice Revoke one mandate, effective in this block. Works before registration too (the signed
    ///         mandate can then never be registered).
    function revoke(bytes32 mandateId, bytes calldata signature) external nonReentrant {
        MandateState storage s = _state[mandateId];
        if (s.status == QantumxTerms.STATUS_REVOKED) revert AlreadyRevoked();
        _requireKey(revokeDigest(mandateId), signature);
        bool before = s.status == QantumxTerms.STATUS_NONE;
        s.status = QantumxTerms.STATUS_REVOKED;
        emit MandateRevoked(mandateId, before);
    }

    /// @notice Kill switch: every mandate registered so far stops working in this block.
    function revokeAll(uint64 deadline, bytes calldata signature) external nonReentrant {
        if (block.timestamp > deadline) revert Expired();
        _requireKey(revokeAllDigest(deadline), signature);
        uint256 n = opNonce++;
        epoch += 1;
        emit AllRevoked(epoch, n);
    }

    /// @notice Move funds out of the vault to `to` (token address(0) = ETH).
    function withdraw(address token, address to, uint256 amount, uint64 deadline, bytes calldata signature)
        external
        nonReentrant
    {
        if (block.timestamp > deadline) revert Expired();
        if (to == address(0)) revert ZeroAddress();
        _requireKey(withdrawDigest(token, to, amount, deadline), signature);
        uint256 n = opNonce++;
        if (token == address(0)) {
            (bool ok, bytes memory ret) = to.call{value: amount}("");
            if (!ok) revert CallFailed(ret);
        } else {
            _callToken(token, abi.encodeWithSelector(QantumxTerms.TRANSFER, to, amount));
        }
        emit Withdrawn(token, to, amount, n);
    }

    /// @notice Replace the controlling key. Signed by the current key. Existing mandates stay as they are.
    function rotateKey(bytes calldata newPublicKey, uint64 deadline, bytes calldata signature) external nonReentrant {
        if (block.timestamp > deadline) revert Expired();
        if (newPublicKey.length != 1952) revert BadKey();
        bytes32 newHash = keccak256(newPublicKey);
        _requireKey(rotateDigest(newHash, deadline), signature);
        uint256 n = opNonce++;
        bytes32 oldHash = keyHash;
        keyPointer = MLDSAPublicKeys.store(newPublicKey);
        keyHash = newHash;
        emit KeyRotated(oldHash, newHash, keyPointer, n);
        FACTORY.noteRotation(oldHash, newHash);
    }

    // ------------------------------------------------------------------ delegate side (ordinary wallet)

    /// @notice Use a mandate: the vault calls `target` with `data` and `value` if every limit holds.
    /// @dev Token mandates: target must be the token, data must be transfer(to, amount), value 0; amount counts.
    ///      ETH mandates: value counts; data must start with the mandate's selector (or be empty for 0x00000000).
    function execute(bytes32 mandateId, address target, bytes calldata data, uint256 value)
        external
        nonReentrant
        returns (bytes memory result)
    {
        uint256 reasons = checkExecute(mandateId, msg.sender, target, data, value);
        if (reasons != 0) revert Refused(reasons);
        QantumxTerms.Mandate storage m = _terms[mandateId];
        MandateState storage s = _state[mandateId];
        uint256 amount = m.token == address(0) ? value : _transferAmount(data);
        uint64 today = uint64(block.timestamp / 1 days);
        if (s.day != today) {
            s.day = today;
            s.spentToday = 0;
        }
        s.spentToday += amount;
        s.spentTotal += amount;
        s.uses += 1;

        address token = m.token;
        uint256 before = token == address(0) ? address(this).balance : IERC20Min(token).balanceOf(address(this));
        if (token == address(0)) {
            bool ok;
            (ok, result) = target.call{value: value}(data);
            if (!ok) revert CallFailed(result);
        } else {
            result = _callToken(token, data);
        }
        uint256 afterBal = token == address(0) ? address(this).balance : IERC20Min(token).balanceOf(address(this));
        // The counted asset may not leave the vault faster than the mandate counted it.
        if (afterBal < before && before - afterBal > amount) revert OverSpent();

        uint256 dayCap = m.maxPerDay;
        emit MandateUsed(mandateId, msg.sender, target, token, amount, today, s.spentToday, dayCap - s.spentToday);
    }

    /// @notice The delegate gives up its own mandate (for example when retiring a bot).
    function renounce(bytes32 mandateId) external nonReentrant {
        MandateState storage s = _state[mandateId];
        if (s.status != QantumxTerms.STATUS_ACTIVE) revert Refused(QantumxTerms.R_REVOKED);
        if (_terms[mandateId].delegate != msg.sender) revert NotDelegate();
        s.status = QantumxTerms.STATUS_RENOUNCED;
        emit MandateRenounced(mandateId, msg.sender);
    }

    // ------------------------------------------------------------------ views

    /// @notice Every reason `caller` could not use `mandateId` with these arguments now (0 = it would pass).
    function checkExecute(bytes32 mandateId, address caller, address target, bytes calldata data, uint256 value)
        public
        view
        returns (uint256 r)
    {
        MandateState storage s = _state[mandateId];
        QantumxTerms.Mandate storage m = _terms[mandateId];
        if (s.registeredAt == 0) {
            r |= QantumxTerms.R_UNKNOWN;
            if (s.status == QantumxTerms.STATUS_REVOKED) r |= QantumxTerms.R_REVOKED;
            return r;
        }
        if (s.status != QantumxTerms.STATUS_ACTIVE) r |= QantumxTerms.R_REVOKED;
        if (s.epoch != epoch) r |= QantumxTerms.R_KILLED;
        if (caller != m.delegate) r |= QantumxTerms.R_NOT_DELEGATE;
        if (block.timestamp < m.validAfter) r |= QantumxTerms.R_NOT_YET;
        if (block.timestamp > m.validUntil) r |= QantumxTerms.R_EXPIRED;
        if (target != m.target) r |= QantumxTerms.R_TARGET;

        uint256 amount;
        if (m.token != address(0)) {
            if (value != 0) r |= QantumxTerms.R_VALUE;
            if (data.length != 68 || bytes4(data[:4]) != QantumxTerms.TRANSFER) {
                return r | QantumxTerms.R_SELECTOR;
            }
            amount = _transferAmount(data);
        } else {
            if (m.selector == bytes4(0)) {
                if (data.length != 0) r |= QantumxTerms.R_SELECTOR;
            } else if (data.length < 4 || bytes4(data[:4]) != m.selector) {
                r |= QantumxTerms.R_SELECTOR;
            }
            amount = value;
            if (value != 0 && _holdsFor(target)) r |= QantumxTerms.R_TOKEN_TARGET;
        }
        if (m.argIndex != QantumxTerms.NO_ARG) {
            uint256 off = 4 + uint256(m.argIndex) * 32;
            if (data.length < off + 32 || bytes32(data[off:off + 32]) != m.argValue) r |= QantumxTerms.R_ARG;
        }
        if (amount == 0) r |= QantumxTerms.R_ZERO;
        if (amount > m.maxPerTx) r |= QantumxTerms.R_OVER_TX;
        if (amount > leftToday(mandateId)) r |= QantumxTerms.R_OVER_DAY;
        uint256 bal = m.token == address(0) ? address(this).balance : _balanceOf(m.token);
        if (amount > bal) r |= QantumxTerms.R_BALANCE;
    }

    /// @notice Reasons a signed mandate would be refused at registration (the signature is checked separately).
    function checkRegister(QantumxTerms.Mandate calldata m) external view returns (uint256) {
        return _checkRegister(m, mandateIdOf(m));
    }

    /// @notice Term rules alone (no state): what the vault refuses to accept as a mandate at all.
    function checkTerms(QantumxTerms.Mandate calldata m) public view returns (uint256 r) {
        if (m.delegate == address(0) || m.delegate == address(this)) r |= QantumxTerms.R_BAD_TERMS;
        if (m.target == address(0) || m.target == address(this) || m.target == address(FACTORY)
            || m.target == address(VERIFIER) || m.target == keyPointer) {
            r |= QantumxTerms.R_BAD_TERMS;
        }
        if (m.maxPerTx == 0 || m.maxPerTx > m.maxPerDay) r |= QantumxTerms.R_BAD_TERMS;
        if (m.argIndex != QantumxTerms.NO_ARG && m.argIndex > 15) r |= QantumxTerms.R_BAD_TERMS;
        if (m.token != address(0)) {
            // Token mandates are transfers of that token only.
            if (m.target != m.token || m.selector != QantumxTerms.TRANSFER) r |= QantumxTerms.R_BAD_TERMS;
        } else if (QantumxTerms.isDeniedSelector(m.selector)) {
            r |= QantumxTerms.R_DENIED_SELECTOR;
        }
        if (m.validUntil <= m.validAfter || m.validUntil < block.timestamp) r |= QantumxTerms.R_BAD_WINDOW;
    }

    function _checkRegister(QantumxTerms.Mandate calldata m, bytes32 mandateId) internal view returns (uint256 r) {
        r = checkTerms(m);
        if (_state[mandateId].status != QantumxTerms.STATUS_NONE) r |= QantumxTerms.R_USED;
    }

    /// @notice What today's cap still allows (limits only; status, window and balance are checked by checkExecute).
    function leftToday(bytes32 mandateId) public view returns (uint256) {
        MandateState storage s = _state[mandateId];
        uint256 cap = _terms[mandateId].maxPerDay;
        if (s.day != uint64(block.timestamp / 1 days)) return cap;
        return cap - s.spentToday;
    }

    function terms(bytes32 mandateId) external view returns (QantumxTerms.Mandate memory) {
        return _terms[mandateId];
    }

    function state(bytes32 mandateId) external view returns (MandateState memory) {
        return _state[mandateId];
    }

    function mandateCount() external view returns (uint256) {
        return mandateIds.length;
    }

    // ------------------------------------------------------------------ internals

    function _transferAmount(bytes calldata data) internal pure returns (uint256) {
        return uint256(bytes32(data[36:68]));
    }

    function _balanceOf(address token) internal view returns (uint256 b) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(IERC20Min.balanceOf.selector, address(this)));
        if (ok && ret.length >= 32) b = abi.decode(ret, (uint256));
    }

    /// True when `target` answers balanceOf(vault) with a non-zero balance: a token the vault holds.
    function _holdsFor(address target) internal view returns (bool) {
        if (target.code.length == 0) return false;
        return _balanceOf(target) != 0;
    }

    /// Calls a token and accepts both standard (returns true) and no-return (USDT-style) tokens.
    function _callToken(address token, bytes memory data) internal returns (bytes memory ret) {
        if (token.code.length == 0) revert CallFailed("");
        bool ok;
        (ok, ret) = token.call(data);
        if (!ok || (ret.length != 0 && (ret.length < 32 || !abi.decode(ret, (bool))))) revert CallFailed(ret);
    }
}
