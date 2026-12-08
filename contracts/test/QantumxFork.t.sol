// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {MLDSAVerifier} from "mldsa-solidity/MLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {QantumxFactory} from "../src/QantumxFactory.sol";
import {QantumxVault} from "../src/QantumxVault.sol";
import {QantumxTerms} from "../src/QantumxTerms.sol";

interface IERC20View {
    function balanceOf(address) external view returns (uint256);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
}

interface IPonsFactory {
    function getLaunchedToken(address token) external view returns (bytes memory);
}

/// Fork tests against Robinhood Chain mainnet (chain 4663): real USDG and a real Pons V2 bonding curve.
/// Run: forge test --ffi --match-contract Fork --fork-url <relay> --evm-version cancun
/// Skipped automatically when not on a 4663 fork.
contract QantumxForkTest is Test {
    address constant USDG = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;
    address constant PONS_V2_FACTORY = 0x7eD598BcEf8bd9Edd8C97A195C6d13f40801EC7e;
    bytes4 constant CURVE_BUY = 0x59a87bc1; // buy(uint256 quoteIn, uint256 minOut, address recipient)

    QantumxFactory factory;
    QantumxVault vault;
    string seed;
    address delegate = makeAddr("delegate");
    address payee = makeAddr("payee");

    function setUp() public {
        if (block.chainid != 4663) {
            vm.skip(true);
            return;
        }
        seed = vm.toString(keccak256("qantumx fork test seed (public, protects nothing)"));
        MLDSAKeyFactory kf = new MLDSAKeyFactory();
        MLDSAVerifier v = new MLDSAVerifier(address(kf));
        factory = new QantumxFactory(v, address(kf));
        vault = QantumxVault(payable(factory.createVault(_ffi("pk", ""), bytes32(0))));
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

    function _register(QantumxTerms.Mandate memory m) internal returns (bytes32 id) {
        id = vault.mandateIdOf(m);
        vault.registerMandate(m, _ffi("sig", vm.toString(id)));
    }

    function test_fork_usdgTransferMandate() public {
        assertEq(IERC20View(USDG).symbol(), "USDG");
        assertEq(IERC20View(USDG).decimals(), 6);
        deal(USDG, address(vault), 100e6);
        bytes32 id = _register(
            QantumxTerms.Mandate({
                delegate: delegate,
                target: USDG,
                selector: QantumxTerms.TRANSFER,
                token: USDG,
                maxPerTx: 5e6,
                maxPerDay: 10e6,
                validAfter: uint64(block.timestamp),
                validUntil: uint64(block.timestamp + 7 days),
                argIndex: 0,
                argValue: bytes32(uint256(uint160(payee))),
                nonce: 1
            })
        );
        vm.startPrank(delegate);
        uint256 g = gasleft();
        vault.execute(id, USDG, abi.encodeWithSelector(QantumxTerms.TRANSFER, payee, 5e6), 0);
        emit log_named_uint("fork: execute real USDG transfer (gas)", g - gasleft());
        vault.execute(id, USDG, abi.encodeWithSelector(QantumxTerms.TRANSFER, payee, 5e6), 0);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_OVER_DAY));
        vault.execute(id, USDG, abi.encodeWithSelector(QantumxTerms.TRANSFER, payee, 1), 0);
        vm.stopPrank();
        assertEq(IERC20View(USDG).balanceOf(payee), 10e6);
        assertEq(IERC20View(USDG).balanceOf(address(vault)), 90e6);
    }

    /// A Pons V2 curve buy through an ETH mandate, recipient pinned to the vault. Finds a token that is still on
    /// its curve at the fork block (phase 0) from the factory's TokenLaunched events given in env, or the default.
    function test_fork_ponsCurveBuyMandate() public {
        address token = vm.envOr("QANTUMX_PONS_TOKEN", address(0x57CCBBB03Bb0A2Fd462D1C64f1b5472f606d4ac7));
        (bool ok, bytes memory ret) =
            PONS_V2_FACTORY.staticcall(abi.encodeWithSelector(bytes4(0x3cf28b5a), token)); // getLaunchedToken
        require(ok && ret.length >= 15 * 32, "pons factory read");
        address curve = address(uint160(uint256(_word(ret, 1))));
        uint256 phase = uint256(_word(ret, 10));
        if (phase != 0) {
            emit log("token left its curve at this block; set QANTUMX_PONS_TOKEN to a token in phase 0");
            vm.skip(true);
            return;
        }
        vm.deal(address(vault), 0.2 ether);
        bytes32 id = _register(
            QantumxTerms.Mandate({
                delegate: delegate,
                target: curve,
                selector: CURVE_BUY,
                token: address(0),
                maxPerTx: 0.002 ether,
                maxPerDay: 0.003 ether,
                validAfter: uint64(block.timestamp),
                validUntil: uint64(block.timestamp + 7 days),
                argIndex: 2,
                argValue: bytes32(uint256(uint160(address(vault)))),
                nonce: 7
            })
        );
        bytes memory buy = abi.encodeWithSelector(CURVE_BUY, 0.002 ether, uint256(0), address(vault));
        vm.prank(delegate);
        uint256 g = gasleft();
        vault.execute(id, curve, buy, 0.002 ether);
        emit log_named_uint("fork: execute Pons V2 curve buy (gas)", g - gasleft());
        uint256 got = IERC20View(token).balanceOf(address(vault));
        emit log_named_uint("fork: tokens bought into the vault", got);
        assertGt(got, 0);
        // The daily cap (0.003 ETH) refuses a second 0.002 ETH buy.
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_OVER_DAY));
        vault.execute(id, curve, buy, 0.002 ether);
        // Buying to the delegate's own wallet is refused by the pinned recipient.
        bytes memory toDelegate = abi.encodeWithSelector(CURVE_BUY, 0.001 ether, uint256(0), delegate);
        vm.prank(delegate);
        vm.expectRevert(abi.encodeWithSelector(QantumxVault.Refused.selector, QantumxTerms.R_ARG));
        vault.execute(id, curve, toDelegate, 0.001 ether);
    }

    function _word(bytes memory b, uint256 i) internal pure returns (bytes32 w) {
        assembly {
            w := mload(add(add(b, 0x20), mul(i, 0x20)))
        }
    }
}
