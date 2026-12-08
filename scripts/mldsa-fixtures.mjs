// Writes contracts/test/fixtures/mldsa-cross.json: ML-DSA keys and signatures made with @noble/post-quantum,
// which the forge test MLDSACross.t.sol checks with the Solidity verifier (skalenetwork/mldsa-solidity).
// Variant on both sides: FIPS 204 ML-DSA.Sign / Verify, pure (not HashML-DSA), empty context string.
// Keys come from fixed public seeds so the file is reproducible; they protect nothing.
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "..", "contracts", "test", "fixtures", "mldsa-cross.json");
const hex = (b) => "0x" + Buffer.from(b).toString("hex");
const seedOf = (label) => keccak_256(new TextEncoder().encode(label)); // 32 bytes

function make(name, alg, seedLabel) {
  const { publicKey, secretKey } = alg.keygen(seedOf(seedLabel));
  const digest = keccak_256(new TextEncoder().encode(`qantumx cross-implementation check ${name}`));
  // Deterministic signing (extraEntropy false) keeps the fixture stable between runs.
  const sig = alg.sign(digest, secretKey, { extraEntropy: false });
  if (!alg.verify(sig, digest, publicKey)) throw new Error(`${name}: noble rejects its own signature`);
  const tamperedSig = Uint8Array.from(sig);
  tamperedSig[100] ^= 0x01;
  const tamperedMsg = Uint8Array.from(digest);
  tamperedMsg[0] ^= 0x80;
  const ctxSig = alg.sign(digest, secretKey, { extraEntropy: false, context: new Uint8Array([1, 2, 3]) });
  const other = alg.keygen(seedOf(seedLabel + " other"));
  // Hedged (randomised) signing is what the browser uses; the verifier must accept it too.
  const hedged = alg.sign(digest, secretKey);
  return {
    publicKey: hex(publicKey),
    message: hex(digest),
    signature: hex(sig),
    hedgedSignature: hex(hedged),
    tamperedSignature: hex(tamperedSig),
    tamperedMessage: hex(tamperedMsg),
    contextSignature: hex(ctxSig),
    otherPublicKey: hex(other.publicKey),
    noble: {
      tamperedSig: alg.verify(tamperedSig, digest, publicKey),
      tamperedMsg: alg.verify(sig, tamperedMsg, publicKey),
      contextSigWithoutContext: alg.verify(ctxSig, digest, publicKey),
      otherKey: alg.verify(sig, digest, other.publicKey),
    },
    sizes: { publicKey: publicKey.length, signature: sig.length },
  };
}

const fixture = {
  generator: "scripts/mldsa-fixtures.mjs with @noble/post-quantum",
  variant: "FIPS 204 pure ML-DSA, empty context, message = 32-byte digest",
  mldsa44: make("ML-DSA-44", ml_dsa44, "qantumx fixture seed 44"),
  mldsa65: make("ML-DSA-65", ml_dsa65, "qantumx fixture seed 65"),
};
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify(fixture, null, 2) + "\n");
console.log("wrote", out, "sizes", fixture.mldsa44.sizes, fixture.mldsa65.sizes, "noble negatives", fixture.mldsa65.noble);
