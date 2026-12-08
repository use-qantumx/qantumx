// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {MLDSAVerifier} from "mldsa-solidity/MLDSAVerifier.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ParamSet, ML_DSA_44, ML_DSA_65} from "mldsa-solidity/IMLDSAVerifier.sol";

// Cross-implementation check: signatures made in Node by the noble post-quantum library (scripts/mldsa-fixtures.mjs)
// must verify in the Solidity verifier, on both the full path and the precomputed path, and every
// tampered input must fail. Regenerate the fixture with `node scripts/mldsa-fixtures.mjs`.
contract MLDSACrossTest is Test {
    MLDSAKeyFactory factory;
    MLDSAVerifier verifier;
    string json;

    function setUp() public {
        factory = new MLDSAKeyFactory();
        verifier = new MLDSAVerifier(address(factory));
        json = vm.readFile("test/fixtures/mldsa-cross.json");
    }

    function _b(string memory key) internal view returns (bytes memory) {
        return vm.parseJsonBytes(json, key);
    }

    function _check(string memory k, ParamSet set, bool precompute) internal {
        bytes memory pk = _b(string.concat(".", k, ".publicKey"));
        bytes memory msg_ = _b(string.concat(".", k, ".message"));
        if (precompute) {
            factory.registerA(set, pk);
            factory.registerT(set, pk);
            assertTrue(factory.isRegistered(set, keccak256(pk)), "registered");
        }
        assertTrue(verifier.verify(set, pk, msg_, _b(string.concat(".", k, ".signature"))), "noble signature accepted");
        assertTrue(verifier.verify(set, pk, msg_, _b(string.concat(".", k, ".hedgedSignature"))), "hedged signature accepted");
        assertFalse(verifier.verify(set, pk, msg_, _b(string.concat(".", k, ".tamperedSignature"))), "tampered sig");
        assertFalse(
            verifier.verify(set, pk, _b(string.concat(".", k, ".tamperedMessage")), _b(string.concat(".", k, ".signature"))),
            "tampered msg"
        );
        assertFalse(verifier.verify(set, pk, msg_, _b(string.concat(".", k, ".contextSignature"))), "non-empty context");
        assertFalse(
            verifier.verify(set, _b(string.concat(".", k, ".otherPublicKey")), msg_, _b(string.concat(".", k, ".signature"))),
            "other key"
        );
    }

    function test_mldsa65_fullPath() public {
        _check("mldsa65", ML_DSA_65, false);
    }

    function test_mldsa65_precomputedPath() public {
        _check("mldsa65", ML_DSA_65, true);
    }

    function test_mldsa44_fullPath() public {
        _check("mldsa44", ML_DSA_44, false);
    }

    function test_mldsa65_wrongParamSet() public view {
        bytes memory pk = _b(".mldsa65.publicKey");
        assertFalse(verifier.verify(ML_DSA_44, pk, _b(".mldsa65.message"), _b(".mldsa65.signature")));
    }

    /// Gas of one verification of a 32-byte digest, both paths (logged; the report quotes these).
    function test_gas_mldsa65() public {
        bytes memory pk = _b(".mldsa65.publicKey");
        bytes memory m = _b(".mldsa65.message");
        bytes memory s = _b(".mldsa65.signature");
        uint256 g = gasleft();
        verifier.verify(ML_DSA_65, pk, m, s);
        emit log_named_uint("verify ML-DSA-65 full path", g - gasleft());
        g = gasleft();
        factory.registerA(ML_DSA_65, pk);
        emit log_named_uint("registerA ML-DSA-65", g - gasleft());
        g = gasleft();
        factory.registerT(ML_DSA_65, pk);
        emit log_named_uint("registerT ML-DSA-65", g - gasleft());
        g = gasleft();
        verifier.verify(ML_DSA_65, pk, m, s);
        emit log_named_uint("verify ML-DSA-65 precomputed", g - gasleft());
    }
}
