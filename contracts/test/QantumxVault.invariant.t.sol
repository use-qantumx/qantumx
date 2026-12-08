// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {QantumxBase, TestToken} from "./QantumxBase.sol";
import {QantumxVault} from "../src/QantumxVault.sol";
import {QantumxTerms} from "../src/QantumxTerms.sol";

/// Random delegates, strangers, clock jumps and key operations against one vault.
contract VaultHandler is Test {
    QantumxVault public vault;
    TestToken public usd;
    bytes32 public id;
    address public delegate;
    address public payee;
    bytes public pk;
    uint256 public perTx;
    uint256 public perDay;

    uint256 public paidOut; // to payee through the mandate
    uint256 public withdrawn; // through signed withdrawals
    uint256 public deposited;
    bool public revoked;
    uint256 public strangerSuccesses;
    mapping(uint256 => uint256) public spentOnDay;
    uint256 public worstDay; // largest per-day total seen
    uint256 public worstTx;

    constructor(QantumxVault v, TestToken u, bytes32 i, address d, address p, bytes memory k, uint256 tx_, uint256 day_) {
        vault = v;
        usd = u;
        id = i;
        delegate = d;
        payee = p;
        pk = k;
        perTx = tx_;
        perDay = day_;
    }

    function _sig(bytes32 digest) internal view returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(pk, digest)));
    }

    function warp(uint32 secs) external {
        vm.warp(vm.getBlockTimestamp() + bound(secs, 1, 30 hours));
    }

    function spend(uint256 amount) external {
        amount = bound(amount, 1, perTx * 2);
        bytes memory data = abi.encodeWithSelector(QantumxTerms.TRANSFER, payee, amount);
        uint256 r = vault.checkExecute(id, delegate, address(usd), data, 0);
        vm.prank(delegate);
        try vault.execute(id, address(usd), data, 0) {
            assertEq(r, 0, "check view agreed");
            paidOut += amount;
            uint256 d = vm.getBlockTimestamp() / 1 days;
            spentOnDay[d] += amount;
            if (spentOnDay[d] > worstDay) worstDay = spentOnDay[d];
            if (amount > worstTx) worstTx = amount;
        } catch {
            assertTrue(r != 0, "check view agreed on refusal");
        }
    }

    function strangerSpend(address who, uint256 amount) external {
        vm.assume(who != delegate);
        amount = bound(amount, 1, perTx);
        vm.prank(who);
        try vault.execute(id, address(usd), abi.encodeWithSelector(QantumxTerms.TRANSFER, who, amount), 0) {
            strangerSuccesses++;
        } catch {}
    }

    function strangerWithdraw(address who, uint256 amount, bytes32 junk) external {
        amount = bound(amount, 1, 1e12);
        vm.prank(who);
        try vault.withdraw(address(usd), who, amount, type(uint64).max, abi.encodePacked(junk)) {
            strangerSuccesses++;
        } catch {}
    }

    function deposit(uint256 amount) external {
        amount = bound(amount, 1, 1_000e6);
        usd.mint(address(this), amount);
        usd.approve(address(vault), amount);
        vault.deposit(address(usd), amount);
        deposited += amount;
    }

    function keyWithdraw(uint256 amount) external {
        uint256 bal = usd.balanceOf(address(vault));
        if (bal == 0) return;
        amount = bound(amount, 1, bal);
        uint64 dl = uint64(vm.getBlockTimestamp() + 1 hours);
        vault.withdraw(address(usd), address(0xA11CE), amount, dl, _sig(vault.withdrawDigest(address(usd), address(0xA11CE), amount, dl)));
        withdrawn += amount;
    }

    function keyRevoke() external {
        if (revoked) return;
        vault.revoke(id, _sig(vault.revokeDigest(id)));
        revoked = true;
    }
}

contract QantumxVaultInvariant is QantumxBase {
    VaultHandler handler;
    uint256 startBalance;

    function setUp() public override {
        super.setUp();
        QantumxTerms.Mandate memory m = _usdMandate(30e6, 70e6);
        m.validUntil = uint64(block.timestamp + 3650 days);
        bytes32 id = _register(m);
        handler = new VaultHandler(vault, usd, id, delegate, payee, pk, 30e6, 70e6);
        startBalance = usd.balanceOf(address(vault));
        targetContract(address(handler));
    }

    /// Every token that left the vault is accounted for by the mandate or by a signed withdrawal.
    function invariant_balanceAccounted() public view {
        assertEq(
            usd.balanceOf(address(vault)),
            startBalance + handler.deposited() - handler.paidOut() - handler.withdrawn()
        );
        assertEq(usd.balanceOf(payee), handler.paidOut());
    }

    /// No UTC day and no single use ever exceeded the signed limits.
    function invariant_limitsHold() public view {
        assertLe(handler.worstDay(), 70e6);
        assertLe(handler.worstTx(), 30e6);
    }

    /// Nobody but the delegate (inside limits) or the key ever moved funds.
    function invariant_noStrangerSuccess() public view {
        assertEq(handler.strangerSuccesses(), 0);
    }

    /// After a revoke, the mandate's total never grows.
    function invariant_revokedStaysRevoked() public view {
        if (handler.revoked()) assertEq(vault.state(handler.id()).status, QantumxTerms.STATUS_REVOKED);
        assertEq(vault.state(handler.id()).spentTotal, handler.paidOut());
    }
}
