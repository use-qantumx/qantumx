// Test helper for forge (ffi): prints an ML-DSA-65 public key or signature as 0x-hex on stdout.
//   node scripts/mldsa-sign.mjs pk  <seed32hex>
//   node scripts/mldsa-sign.mjs sig <seed32hex> <digest32hex>
// Seeds used by the tests are public test values; nothing real is ever signed with them.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const [mode, seedHex, digestHex] = process.argv.slice(2);
const bytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const seed = bytes(seedHex);
if (seed.length !== 32) throw new Error("seed must be 32 bytes");
const { publicKey, secretKey } = ml_dsa65.keygen(seed);
let out;
if (mode === "pk") out = publicKey;
else if (mode === "sig") {
  const d = bytes(digestHex);
  if (d.length !== 32) throw new Error("digest must be 32 bytes");
  out = ml_dsa65.sign(d, secretKey);
} else throw new Error("mode must be pk or sig");
process.stdout.write("0x" + Buffer.from(out).toString("hex"));
