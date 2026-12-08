// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {IMLDSAVerifier, ParamSet} from "mldsa-solidity/IMLDSAVerifier.sol";
import {QantumxFactory} from "../src/QantumxFactory.sol";
import {QantumxVault} from "../src/QantumxVault.sol";
import {QantumxTerms} from "../src/QantumxTerms.sol";

/// Stand-in verifier for the limit logic tests: a "signature" is keccak256(publicKey, message). The real
/// ML-DSA path is covered separately in QantumxMLDSA.t.sol (real verifier, real noble signatures).
contract HashVerifier is IMLDSAVerifier {
    function verify(ParamSet, bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        pure
        returns (bool)
    {
        return signature.length == 32 && bytes32(signature) == keccak256(abi.encodePacked(publicKey, message));
    }

    function supportsParamSet(ParamSet) external pure returns (bool) {
        return true;
    }

    function supportsInterface(bytes4) external pure returns (bool) {
        return true;
    }
}

/// Plain 6-decimal token like USDG (returns true).
contract TestToken {
    string public name = "Test Dollar";
    string public symbol = "TUSD";
    uint8 public decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external virtual returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
        return true;
    }
}

/// USDT-style token: transfer returns nothing.
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function transfer(address to, uint256 a) external {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
    }
}

/// Hostile token: takes twice the declared amount from the sender.
contract GreedyToken is TestToken {
    function transfer(address to, uint256 a) external override returns (bool) {
        balanceOf[msg.sender] -= 2 * a;
        balanceOf[to] += 2 * a;
        return true;
    }
}

/// A payable "router" that records buys; recipient is the third argument like a curve buy(quoteIn,minOut,recipient).
contract TestRouter {
    uint256 public bought;
    address public lastRecipient;

    function buy(uint256 quoteIn, uint256, address recipient) external payable returns (uint256) {
        require(msg.value == quoteIn, "value");
        bought += msg.value;
        lastRecipient = recipient;
        return msg.value * 1000;
    }
}

/// Hostile target that tries to re-enter the vault during execute.
contract ReentrantTarget {
    QantumxVault public vault;
    bytes32 public id;
    bool public reentered;

    function arm(QantumxVault v, bytes32 i) external {
        vault = v;
        id = i;
    }

    function buy(uint256, uint256, address) external payable {
        // Try to spend again from inside the first call; the vault's guard must refuse.
        vault.execute(id, address(this), abi.encodeWithSelector(this.buy.selector, msg.value, 0, address(vault)), msg.value);
        reentered = true;
    }
}

abstract contract QantumxBase is Test {
    HashVerifier verifier;
    QantumxFactory factory;
    QantumxVault vault;
    TestToken usd;
    bytes pk;
    address delegate = address(0xD1);
    address payee = address(0xBEEF);
    address stranger = address(0x5157);

    uint64 constant T0 = 1_796_601_600; // a UTC midnight

    function setUp() public virtual {
        vm.warp(T0 + 3 hours);
        verifier = new HashVerifier();
        factory = new QantumxFactory(verifier, address(0xFAC7));
        pk = _key(1);
        vault = QantumxVault(payable(factory.createVault(pk, bytes32(0))));
        usd = new TestToken();
        usd.mint(address(vault), 1_000e6);
        vm.deal(address(vault), 10 ether);
    }

    function _key(uint256 n) internal pure returns (bytes memory k) {
        k = new bytes(1952);
        for (uint256 i; i < 1952; i += 32) {
            bytes32 w = keccak256(abi.encode(n, i));
            for (uint256 j; j < 32 && i + j < 1952; ++j) {
                k[i + j] = w[j];
            }
        }
    }

    function _sig(bytes memory key, bytes32 digest) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(key, digest)));
    }

    function _usdMandate(uint256 perTx, uint256 perDay) internal view returns (QantumxTerms.Mandate memory m) {
        m = QantumxTerms.Mandate({
            delegate: delegate,
            target: address(usd),
            selector: QantumxTerms.TRANSFER,
            token: address(usd),
            maxPerTx: perTx,
            maxPerDay: perDay,
            validAfter: uint64(block.timestamp),
            validUntil: uint64(block.timestamp + 7 days),
            argIndex: 0,
            argValue: bytes32(uint256(uint160(payee))),
            nonce: 1
        });
    }

    function _register(QantumxTerms.Mandate memory m) internal returns (bytes32 id) {
        id = vault.mandateIdOf(m);
        vault.registerMandate(m, _sig(pk, id));
    }

    function _pay(uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(QantumxTerms.TRANSFER, address(0xBEEF), amount);
    }
}
