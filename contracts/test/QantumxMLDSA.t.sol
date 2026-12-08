// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {MLDSAVerifier} from "mldsa-solidity/MLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";
import {QantumxFactory} from "../src/QantumxFactory.sol";
import {QantumxVault} from "../src/QantumxVault.sol";
import {QantumxTerms} from "../src/QantumxTerms.sol";
import {TestToken} from "./QantumxBase.sol";

/// The full key path with the real verifier and real ML-DSA-65 signatures made by the noble library in Node
/// (scripts/mldsa-sign.mjs through ffi). Run with: forge test --ffi --match-contract QantumxMLDSA
contract QantumxMLDSATest is Test {
    MLDSAKeyFactory keyFactory;
    MLDSAVerifier verifier;
    QantumxFactory factory;
    QantumxVault vault;
    TestToken usd;
    string seed;
    bytes pk;
    address delegate = address(0xD1);
    address payee = address(0xBEEF);

    function setUp() public {
        seed = vm.toString(keccak256("qantumx forge test seed (public, protects nothing)"));
        keyFactory = new MLDSAKeyFactory();
        verifier = new MLDSAVerifier(address(keyFactory));
        factory = new QantumxFactory(verifier, address(keyFactory));
        pk = _ffi("pk", "");
        vault = QantumxVault(payable(factory.createVault(pk, bytes32(0))));
        usd = new TestToken();
        usd.mint(address(vault), 500e6);
    }

    function _ffi(string memory mode, string memory digest) internal returns (bytes memory) {
        string[] memory cmd = new string[](5);
        cmd[0] = "node";
        cmd[1] = "../scripts/mldsa-sign.mjs";
        cmd[2] = mode;
        cmd[3] = seed;
        cmd[4] = digest;
        return vm.ffi(cmd);
    }

    function _sign(bytes32 digest) internal returns (bytes memory) {
        return _ffi("sig", vm.toString(digest));
    }

    function _mandate() internal view returns (QantumxTerms.Mandate memory) {
        return QantumxTerms.Mandate({
            delegate: delegate,
            target: address(usd),
            selector: QantumxTerms.TRANSFER,
            token: address(usd),
            maxPerTx: 25e6,
            maxPerDay: 50e6,
            validAfter: uint64(block.timestamp),
            validUntil: uint64(block.timestamp + 30 days),
            argIndex: 0,
            argValue: bytes32(uint256(uint160(payee))),
            nonce: 1
        });
    }

    function test_realKey_fullLifecycle() public {
        assertEq(keccak256(vault.publicKey()), keccak256(pk));
        QantumxTerms.Mandate memory m = _mandate();
        bytes32 id = vault.mandateIdOf(m);
        bytes memory sig = _sign(id);
        assertEq(sig.length, 3309);
        assertTrue(vault.isValidKeySignature(id, sig));

        // A tampered signature is refused by the contract.
        bytes memory bad = bytes.concat(sig);
        bad[200] = bytes1(uint8(bad[200]) ^ 0x01);
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.registerMandate(m, bad);
        // Changed terms (higher cap) with the original signature are refused.
        QantumxTerms.Mandate memory greedy = _mandate();
        greedy.maxPerDay = 500e6;
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.registerMandate(greedy, sig);

        uint256 g = gasleft();
        vault.registerMandate(m, sig);
        emit log_named_uint("registerMandate, key not precomputed (gas)", g - gasleft());

        vm.prank(delegate);
        g = gasleft();
        vault.execute(id, address(usd), abi.encodeWithSelector(QantumxTerms.TRANSFER, payee, 20e6), 0);
        emit log_named_uint("execute USDG-style transfer (gas)", g - gasleft());
        assertEq(usd.balanceOf(payee), 20e6);

        bytes memory rsig = _sign(vault.revokeDigest(id));
        g = gasleft();
        vault.revoke(id, rsig);
        emit log_named_uint("revoke, key not precomputed (gas)", g - gasleft());
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_REVOKED));
        vault.execute(id, address(usd), abi.encodeWithSelector(QantumxTerms.TRANSFER, payee, 1e6), 0);

        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes memory wsig = _sign(vault.withdrawDigest(address(usd), payee, 100e6, dl));
        vault.withdraw(address(usd), payee, 100e6, dl, wsig);
        assertEq(usd.balanceOf(payee), 120e6);
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.withdraw(address(usd), payee, 100e6, dl, wsig);
    }

    function test_realKey_precomputedPath_gas() public {
        uint256 g = gasleft();
        keyFactory.registerA(ML_DSA_65, pk);
        emit log_named_uint("MLDSAKeyFactory.registerA (gas)", g - gasleft());
        g = gasleft();
        keyFactory.registerT(ML_DSA_65, pk);
        emit log_named_uint("MLDSAKeyFactory.registerT (gas)", g - gasleft());
        QantumxTerms.Mandate memory m = _mandate();
        bytes32 id = vault.mandateIdOf(m);
        bytes memory sig = _sign(id);
        g = gasleft();
        vault.registerMandate(m, sig);
        emit log_named_uint("registerMandate, key precomputed (gas)", g - gasleft());
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes memory ksig = _sign(vault.revokeAllDigest(dl));
        g = gasleft();
        vault.revokeAll(dl, ksig);
        emit log_named_uint("revokeAll, key precomputed (gas)", g - gasleft());
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_KILLED));
        vault.execute(id, address(usd), abi.encodeWithSelector(QantumxTerms.TRANSFER, payee, 1e6), 0);
    }

    function test_realKey_rotation() public {
        string memory oldSeed = seed;
        seed = vm.toString(keccak256("qantumx forge test seed 2 (public)"));
        bytes memory newPk = _ffi("pk", "");
        seed = oldSeed;
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes memory sig = _sign(vault.rotateDigest(keccak256(newPk), dl));
        vault.rotateKey(newPk, dl, sig);
        assertEq(vault.keyHash(), keccak256(newPk));
        // The old key's signatures stop working.
        QantumxTerms.Mandate memory m = _mandate();
        bytes32 id = vault.mandateIdOf(m);
        bytes memory oldSig = _sign(id);
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.registerMandate(m, oldSig);
        seed = vm.toString(keccak256("qantumx forge test seed 2 (public)"));
        vault.registerMandate(m, _sign(id));
    }

    function test_deployGas() public {
        uint256 g = gasleft();
        MLDSAKeyFactory kf = new MLDSAKeyFactory();
        emit log_named_uint("deploy MLDSAKeyFactory (gas)", g - gasleft());
        g = gasleft();
        MLDSAVerifier v = new MLDSAVerifier(address(kf));
        emit log_named_uint("deploy MLDSAVerifier (gas)", g - gasleft());
        g = gasleft();
        QantumxFactory f = new QantumxFactory(v, address(kf));
        emit log_named_uint("deploy QantumxFactory (gas)", g - gasleft());
        g = gasleft();
        f.createVault(pk, bytes32(uint256(1)));
        emit log_named_uint("createVault (gas)", g - gasleft());
    }
}
