// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {QantumxBase, TestToken, NoReturnToken, GreedyToken, TestRouter, ReentrantTarget} from "./QantumxBase.sol";
import {QantumxVault} from "../src/QantumxVault.sol";
import {QantumxTerms} from "../src/QantumxTerms.sol";

contract QantumxVaultTest is QantumxBase {
    // ------------------------------------------------------------ registration

    function test_register_indexesAndStores() public {
        QantumxTerms.Mandate memory m = _usdMandate(50e6, 100e6);
        bytes32 id = _register(m);
        assertEq(factory.vaultOfMandate(id), address(vault));
        assertEq(vault.state(id).status, QantumxTerms.STATUS_ACTIVE);
        assertEq(vault.terms(id).maxPerDay, 100e6);
        assertEq(vault.mandateCount(), 1);
        assertEq(vault.leftToday(id), 100e6);
    }

    function test_register_badSignature_reverts() public {
        QantumxTerms.Mandate memory m = _usdMandate(50e6, 100e6);
        bytes32 id = vault.mandateIdOf(m);
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.registerMandate(m, _sig(_key(2), id)); // another key
    }

    function test_register_signatureForOtherVault_reverts() public {
        QantumxVault other = QantumxVault(payable(factory.createVault(pk, bytes32(uint256(7)))));
        QantumxTerms.Mandate memory m = _usdMandate(50e6, 100e6);
        bytes32 idOther = other.mandateIdOf(m);
        assertTrue(idOther != vault.mandateIdOf(m), "domain separates vaults");
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.registerMandate(m, _sig(pk, idOther));
    }

    function test_register_replay_refused() public {
        QantumxTerms.Mandate memory m = _usdMandate(50e6, 100e6);
        bytes32 id = _register(m);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_USED));
        vault.registerMandate(m, _sig(pk, id));
        // Same terms with a new nonce is a different mandate.
        m.nonce = 2;
        _register(m);
        assertEq(vault.mandateCount(), 2);
    }

    function test_terms_refused() public {
        QantumxTerms.Mandate memory m = _usdMandate(50e6, 100e6);
        m.target = address(0x1234); // token mandate must target its token
        assertEq(vault.checkTerms(m) & QantumxTerms.R_BAD_TERMS, QantumxTerms.R_BAD_TERMS);
        m = _usdMandate(50e6, 100e6);
        m.selector = 0x095ea7b3; // approve on a token mandate
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_BAD_TERMS != 0);
        m = _usdMandate(200e6, 100e6); // per-tx above per-day
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_BAD_TERMS != 0);
        m = _usdMandate(0, 100e6);
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_BAD_TERMS != 0);
        m = _usdMandate(50e6, 100e6);
        m.delegate = address(0);
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_BAD_TERMS != 0);
        m = _usdMandate(50e6, 100e6);
        m.validUntil = m.validAfter;
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_BAD_WINDOW != 0);
        m = _usdMandate(50e6, 100e6);
        m.argIndex = 16;
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_BAD_TERMS != 0);
        // ETH mandates may not call the vault, the factory, the verifier or the key data.
        address[4] memory forbidden = [address(vault), address(factory), address(verifier), vault.keyPointer()];
        for (uint256 i; i < 4; ++i) {
            m = _ethMandate(forbidden[i], TestRouter.buy.selector);
            assertTrue(vault.checkTerms(m) & QantumxTerms.R_BAD_TERMS != 0);
        }
        // ETH mandates may not use token-moving or approval selectors.
        m = _ethMandate(address(usd), QantumxTerms.TRANSFER);
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_DENIED_SELECTOR != 0);
        m = _ethMandate(address(usd), 0x095ea7b3);
        assertTrue(vault.checkTerms(m) & QantumxTerms.R_DENIED_SELECTOR != 0);
        bytes memory denied = _sig(pk, vault.mandateIdOf(m));
        vm.expectRevert();
        vault.registerMandate(m, denied);
    }

    // ------------------------------------------------------------ token mandate use

    function test_execute_transfer_withinLimits() public {
        bytes32 id = _register(_usdMandate(50e6, 100e6));
        vm.prank(delegate);
        vault.execute(id, address(usd), _pay(40e6), 0);
        assertEq(usd.balanceOf(payee), 40e6);
        assertEq(vault.leftToday(id), 60e6);
        assertEq(vault.state(id).uses, 1);
        assertEq(vault.state(id).spentTotal, 40e6);
    }

    function test_execute_refusals() public {
        bytes32 id = _register(_usdMandate(50e6, 100e6));
        // Not the delegate.
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_NOT_DELEGATE));
        vault.execute(id, address(usd), _pay(1e6), 0);
        // Over per-use cap.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_OVER_TX));
        vault.execute(id, address(usd), _pay(51e6), 0);
        // Wrong recipient (pinned argument).
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_ARG));
        vault.execute(id, address(usd), abi.encodeWithSelector(QantumxTerms.TRANSFER, stranger, 1e6), 0);
        // Wrong selector on a token mandate.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_SELECTOR));
        vault.execute(id, address(usd), abi.encodeWithSelector(bytes4(0x095ea7b3), payee, 1e6), 0);
        // Wrong target.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_TARGET));
        vault.execute(id, address(0x1234), _pay(1e6), 0);
        // ETH sent along a token mandate.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_VALUE));
        vault.execute(id, address(usd), _pay(1e6), 1);
        // Zero amount.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_ZERO));
        vault.execute(id, address(usd), _pay(0), 0);
        // Unknown id.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_UNKNOWN));
        vault.execute(bytes32(uint256(1)), address(usd), _pay(1e6), 0);
    }

    function test_execute_dailyCap_andUtcMidnight() public {
        bytes32 id = _register(_usdMandate(50e6, 100e6));
        vm.startPrank(delegate);
        vault.execute(id, address(usd), _pay(50e6), 0);
        vault.execute(id, address(usd), _pay(50e6), 0);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_OVER_DAY));
        vault.execute(id, address(usd), _pay(1), 0);
        // One second before midnight UTC: still the same day.
        vm.warp(T0 + 1 days - 1);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_OVER_DAY));
        vault.execute(id, address(usd), _pay(1), 0);
        // Midnight UTC: a new bucket.
        vm.warp(T0 + 1 days);
        assertEq(vault.leftToday(id), 100e6);
        vault.execute(id, address(usd), _pay(50e6), 0);
        vm.stopPrank();
        assertEq(vault.state(id).spentToday, 50e6);
        assertEq(vault.state(id).spentTotal, 150e6);
    }

    function test_execute_window() public {
        QantumxTerms.Mandate memory m = _usdMandate(50e6, 100e6);
        m.validAfter = uint64(block.timestamp + 1 hours);
        m.validUntil = uint64(block.timestamp + 2 hours);
        bytes32 id = _register(m);
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_NOT_YET));
        vault.execute(id, address(usd), _pay(1e6), 0);
        vm.warp(m.validAfter);
        vm.prank(delegate);
        vault.execute(id, address(usd), _pay(1e6), 0);
        vm.warp(m.validUntil + 1);
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_EXPIRED));
        vault.execute(id, address(usd), _pay(1e6), 0);
    }

    function test_execute_balance() public {
        QantumxTerms.Mandate memory m = _usdMandate(5_000e6, 10_000e6);
        bytes32 id = _register(m);
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_BALANCE));
        vault.execute(id, address(usd), _pay(1_001e6), 0);
    }

    function test_noReturnToken_and_greedyToken() public {
        NoReturnToken nr = new NoReturnToken();
        nr.mint(address(vault), 100);
        QantumxTerms.Mandate memory m = _usdMandate(10, 20);
        m.target = address(nr);
        m.token = address(nr);
        bytes32 id = _register(m);
        vm.prank(delegate);
        vault.execute(id, address(nr), _pay(10), 0);
        assertEq(nr.balanceOf(payee), 10);

        GreedyToken g = new GreedyToken();
        g.mint(address(vault), 100);
        m.target = address(g);
        m.token = address(g);
        id = _register(m);
        vm.prank(delegate);
        vm.expectRevert(QantumxVault.OverSpent.selector);
        vault.execute(id, address(g), _pay(10), 0);
    }

    // ------------------------------------------------------------ revocation

    function test_revoke_sameBlock() public {
        bytes32 id = _register(_usdMandate(50e6, 100e6));
        vault.revoke(id, _sig(pk, vault.revokeDigest(id)));
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_REVOKED));
        vault.execute(id, address(usd), _pay(1e6), 0);
        bytes memory again = _sig(pk, vault.revokeDigest(id));
        vm.expectRevert(QantumxVault.AlreadyRevoked.selector);
        vault.revoke(id, again);
    }

    function test_revoke_wrongKey_reverts() public {
        bytes32 id = _register(_usdMandate(50e6, 100e6));
        bytes memory wrong = _sig(_key(9), vault.revokeDigest(id));
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.revoke(id, wrong);
    }

    function test_revoke_beforeRegistration_blocksIt() public {
        QantumxTerms.Mandate memory m = _usdMandate(50e6, 100e6);
        bytes32 id = vault.mandateIdOf(m);
        vault.revoke(id, _sig(pk, vault.revokeDigest(id)));
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_USED));
        vault.registerMandate(m, _sig(pk, id));
    }

    function test_revokeAll_killsEveryMandate() public {
        bytes32 a = _register(_usdMandate(50e6, 100e6));
        QantumxTerms.Mandate memory m2 = _usdMandate(10e6, 20e6);
        m2.nonce = 2;
        bytes32 b = _register(m2);
        uint64 dl = uint64(block.timestamp + 1 hours);
        vault.revokeAll(dl, _sig(pk, vault.revokeAllDigest(dl)));
        assertEq(vault.epoch(), 1);
        vm.startPrank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_KILLED));
        vault.execute(a, address(usd), _pay(1e6), 0);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_KILLED));
        vault.execute(b, address(usd), _pay(1e6), 0);
        vm.stopPrank();
        // A mandate signed afterwards works.
        QantumxTerms.Mandate memory m3 = _usdMandate(10e6, 20e6);
        m3.nonce = 3;
        bytes32 c = _register(m3);
        vm.prank(delegate);
        vault.execute(c, address(usd), _pay(1e6), 0);
    }

    function test_renounce() public {
        bytes32 id = _register(_usdMandate(50e6, 100e6));
        vm.expectRevert(QantumxVault.NotDelegate.selector);
        vault.renounce(id);
        vm.prank(delegate);
        vault.renounce(id);
        assertEq(vault.state(id).status, QantumxTerms.STATUS_RENOUNCED);
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_REVOKED));
        vault.execute(id, address(usd), _pay(1e6), 0);
    }

    // ------------------------------------------------------------ withdraw + rotation

    function test_withdraw_signed_once() public {
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes memory s = _sig(pk, vault.withdrawDigest(address(usd), payee, 100e6, dl));
        vm.prank(stranger); // anyone may submit; only the key authorises
        vault.withdraw(address(usd), payee, 100e6, dl, s);
        assertEq(usd.balanceOf(payee), 100e6);
        vm.expectRevert(QantumxVault.BadSignature.selector); // nonce moved on: replay fails
        vault.withdraw(address(usd), payee, 100e6, dl, s);
        // Changing any field breaks the signature.
        bytes memory s2 = _sig(pk, vault.withdrawDigest(address(usd), payee, 1e6, dl));
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.withdraw(address(usd), stranger, 1e6, dl, s2);
        // ETH.
        bytes memory s3 = _sig(pk, vault.withdrawDigest(address(0), payee, 1 ether, dl));
        vault.withdraw(address(0), payee, 1 ether, dl, s3);
        assertEq(payee.balance, 1 ether);
        // Deadline.
        vm.warp(dl + 1);
        bytes memory s4 = _sig(pk, vault.withdrawDigest(address(0), payee, 1 ether, dl));
        vm.expectRevert(QantumxVault.Expired.selector);
        vault.withdraw(address(0), payee, 1 ether, dl, s4);
    }

    function test_rotateKey() public {
        bytes memory newPk = _key(2);
        uint64 dl = uint64(block.timestamp + 1 hours);
        vault.rotateKey(newPk, dl, _sig(pk, vault.rotateDigest(keccak256(newPk), dl)));
        assertEq(vault.keyHash(), keccak256(newPk));
        assertEq(keccak256(vault.publicKey()), keccak256(newPk));
        assertEq(factory.vaultsOfKey(keccak256(newPk))[0], address(vault));
        QantumxTerms.Mandate memory m = _usdMandate(1e6, 2e6);
        bytes32 id = vault.mandateIdOf(m);
        vm.expectRevert(QantumxVault.BadSignature.selector);
        vault.registerMandate(m, _sig(pk, id)); // old key no longer works
        vault.registerMandate(m, _sig(newPk, id));
    }

    // ------------------------------------------------------------ ETH mandates (router style)

    function _ethMandate(address target, bytes4 sel) internal view returns (QantumxTerms.Mandate memory m) {
        m = QantumxTerms.Mandate({
            delegate: delegate,
            target: target,
            selector: sel,
            token: address(0),
            maxPerTx: 0.05 ether,
            maxPerDay: 0.05 ether,
            validAfter: uint64(block.timestamp),
            validUntil: uint64(block.timestamp + 7 days),
            argIndex: 2,
            argValue: bytes32(uint256(uint160(address(vault)))),
            nonce: 1
        });
    }

    function test_ethMandate_router() public {
        TestRouter r = new TestRouter();
        bytes32 id = _register(_ethMandate(address(r), TestRouter.buy.selector));
        bytes memory buy = abi.encodeWithSelector(TestRouter.buy.selector, 0.03 ether, 0, address(vault));
        vm.prank(delegate);
        vault.execute(id, address(r), buy, 0.03 ether);
        assertEq(r.bought(), 0.03 ether);
        assertEq(r.lastRecipient(), address(vault));
        // Today only 0.02 ETH is left.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_OVER_DAY));
        vault.execute(id, address(r), buy, 0.03 ether);
        // Buying for someone else is refused by the pinned recipient.
        bytes memory toMe = abi.encodeWithSelector(TestRouter.buy.selector, 0.01 ether, 0, delegate);
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_ARG));
        vault.execute(id, address(r), toMe, 0.01 ether);
    }

    function test_ethMandate_plainSend() public {
        QantumxTerms.Mandate memory m = _ethMandate(payee, bytes4(0));
        m.argIndex = QantumxTerms.NO_ARG;
        m.argValue = bytes32(0);
        bytes32 id = _register(m);
        vm.prank(delegate);
        vault.execute(id, payee, "", 0.01 ether);
        assertEq(payee.balance, 0.01 ether);
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_SELECTOR));
        vault.execute(id, payee, hex"12345678", 0.01 ether);
    }

    function test_ethMandate_tokenTarget_refused() public {
        // An ETH mandate aimed at a contract that reports a balance for the vault (a token it holds).
        QantumxTerms.Mandate memory m = _ethMandate(address(usd), bytes4(0x12345678));
        m.argIndex = QantumxTerms.NO_ARG;
        bytes32 id = _register(m);
        vm.prank(delegate);
        vm.expectRevert(
            abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_TOKEN_TARGET)
        );
        vault.execute(id, address(usd), hex"12345678", 0.01 ether);
    }

    function test_reentrancy_refused() public {
        ReentrantTarget t = new ReentrantTarget();
        QantumxTerms.Mandate memory m = _ethMandate(address(t), ReentrantTarget.buy.selector);
        m.delegate = address(t); // even when the target itself is the delegate
        m.argIndex = QantumxTerms.NO_ARG;
        bytes32 id = _register(m);
        t.arm(vault, id);
        vm.prank(address(t));
        vm.expectRevert(); // CallFailed(Locked)
        vault.execute(id, address(t), abi.encodeWithSelector(ReentrantTarget.buy.selector, 0.01 ether, 0, address(vault)), 0.01 ether);
        assertFalse(t.reentered());
        assertEq(address(vault).balance, 10 ether);
    }

    // ------------------------------------------------------------ no privileged paths

    function test_noAdminFunctions() public {
        bytes4[9] memory admin = [
            bytes4(keccak256("owner()")),
            bytes4(keccak256("transferOwnership(address)")),
            bytes4(keccak256("renounceOwnership()")),
            bytes4(keccak256("pause()")),
            bytes4(keccak256("unpause()")),
            bytes4(keccak256("upgradeTo(address)")),
            bytes4(keccak256("upgradeToAndCall(address,bytes)")),
            bytes4(keccak256("setVerifier(address)")),
            bytes4(keccak256("admin()"))
        ];
        for (uint256 i; i < admin.length; ++i) {
            (bool okV,) = address(vault).call(abi.encodeWithSelector(admin[i], address(1), ""));
            (bool okF,) = address(factory).call(abi.encodeWithSelector(admin[i], address(1), ""));
            assertFalse(okV, "vault has no admin function");
            assertFalse(okF, "factory has no admin function");
        }
        // The factory's index hooks only accept its own vaults.
        vm.expectRevert(bytes4(keccak256("NotVault()")));
        factory.noteMandate(bytes32(0), stranger);
        vm.expectRevert(bytes4(keccak256("NotVault()")));
        factory.noteRotation(bytes32(0), bytes32(0));
    }

    function test_factory_predict_and_deposit() public {
        bytes memory k = _key(5);
        address predicted = factory.predictVault(k, bytes32(uint256(3)));
        address v = factory.createVault(k, bytes32(uint256(3)));
        assertEq(predicted, v);
        assertEq(factory.vaultsOfKey(keccak256(k))[0], v);
        vm.expectRevert(); // same key + salt twice
        factory.createVault(k, bytes32(uint256(3)));
        // ERC-20 deposit through approve + deposit.
        usd.mint(stranger, 5e6);
        vm.startPrank(stranger);
        usd.approve(v, 5e6);
        QantumxVault(payable(v)).deposit(address(usd), 5e6);
        vm.stopPrank();
        assertEq(usd.balanceOf(v), 5e6);
        // ETH deposit.
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = v.call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(v.balance, 1 ether);
    }

    // ------------------------------------------------------------ fuzz

    /// Across any sequence of uses and clock jumps, one UTC day never spends more than maxPerDay and one use
    /// never more than maxPerTx.
    function testFuzz_dailyCap(uint256 seed, uint8 steps) public {
        uint256 perTx = 30e6;
        uint256 perDay = 70e6;
        QantumxTerms.Mandate memory m = _usdMandate(perTx, perDay);
        m.validUntil = uint64(block.timestamp + 60 days);
        bytes32 id = _register(m);
        uint256 n = bound(steps, 1, 40);
        // vm.getBlockTimestamp: via-IR may cache block.timestamp inside one test function.
        uint256 dayStart = vm.getBlockTimestamp() / 1 days;
        uint256[64] memory perDaySpent;
        for (uint256 i; i < n; ++i) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            vm.warp(vm.getBlockTimestamp() + (seed % 9 hours));
            uint256 amt = 1 + (seed >> 32) % 40e6;
            uint256 r = vault.checkExecute(id, delegate, address(usd), _pay(amt), 0);
            vm.prank(delegate);
            if (r == 0) {
                vault.execute(id, address(usd), _pay(amt), 0);
                uint256 d = vm.getBlockTimestamp() / 1 days - dayStart;
                perDaySpent[d] += amt;
                assertLe(amt, perTx);
                assertLe(perDaySpent[d], perDay);
            } else {
                vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, r));
                vault.execute(id, address(usd), _pay(amt), 0);
            }
        }
    }

    /// No signature over one operation can be used for another vault, operation or nonce.
    function testFuzz_withdrawReplay(uint96 amount, uint8 replays) public {
        amount = uint96(bound(amount, 1, 100e6));
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes memory s = _sig(pk, vault.withdrawDigest(address(usd), payee, amount, dl));
        vault.withdraw(address(usd), payee, amount, dl, s);
        for (uint256 i; i < bound(replays, 1, 5); ++i) {
            vm.expectRevert(QantumxVault.BadSignature.selector);
            vault.withdraw(address(usd), payee, amount, dl, s);
        }
        assertEq(usd.balanceOf(payee), amount);
    }

    /// A random 4-byte selector on a token mandate is always refused unless it is transfer.
    function testFuzz_selectorOutsideMandate(bytes4 sel, address to, uint256 amt) public {
        vm.assume(sel != QantumxTerms.TRANSFER);
        bytes32 id = _register(_usdMandate(50e6, 100e6));
        bytes memory data = abi.encodeWithSelector(sel, to, amt);
        uint256 r = vault.checkExecute(id, delegate, address(usd), data, 0);
        assertTrue(r & QantumxTerms.R_SELECTOR != 0);
        vm.prank(delegate);
        vm.expectRevert();
        vault.execute(id, address(usd), data, 0);
    }
}

/// Digest vectors for the site's TypeScript (src/lib/mandate/typed.test.ts pins the same numbers).
contract QantumxDigestVector is QantumxBase {
    function test_digestVector() public {
        QantumxTerms.Mandate memory m = QantumxTerms.Mandate({
            delegate: address(0xD1),
            target: address(0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168),
            selector: QantumxTerms.TRANSFER,
            token: address(0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168),
            maxPerTx: 5e6,
            maxPerDay: 10e6,
            validAfter: 1796601600,
            validUntil: 1797206400,
            argIndex: 0,
            argValue: bytes32(uint256(uint160(address(0xBEEF)))),
            nonce: 42
        });
        emit log_named_address("vault", address(vault));
        emit log_named_uint("chainid", block.chainid);
        emit log_named_bytes32("mandateId", vault.mandateIdOf(m));
        emit log_named_bytes32("revokeDigest", vault.revokeDigest(vault.mandateIdOf(m)));
        emit log_named_bytes32("withdrawDigest", vault.withdrawDigest(address(0), address(0xBEEF), 1 ether, 1797206400));
        emit log_named_bytes32("revokeAllDigest", vault.revokeAllDigest(1797206400));
        emit log_named_bytes32("rotateDigest", vault.rotateDigest(keccak256("new key"), 1797206400));
    }
}
