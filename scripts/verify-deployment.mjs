// Proves that deployed addresses run exactly this repository's contracts.
//   (cd contracts && ./setup.sh && forge build --force) && npm run contracts:artifacts -- --check
//   npm run verify-deployment -- --key-factory 0x.. --verifier 0x.. --factory 0x.. \
//     [--key-factory-tx 0x..] [--verifier-tx 0x..] [--factory-tx 0x..] [--vault 0x..]
// With no flags it reads the addresses from src/config/deployment.json (what the site uses).
// Prints OK/FAIL per check and exits non-zero on any FAIL. See scripts/verify-lib.mjs.
// RPC: VERIFY_RPC_URL from your shell, else the public Robinhood Chain endpoint.
import { readFileSync } from "node:fs";
import { verifyDeployment } from "./verify-lib.mjs";

const RPC = process.env.VERIFY_RPC_URL || "https://rpc.mainnet.chain.robinhood.com";
const args = process.argv.slice(2);
const opt = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);

async function rpc(method, params) {
  const res = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await res.json();
  if (!body || typeof body !== "object" || !("result" in body || "error" in body)) throw new Error("malformed JSON-RPC answer");
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

let dep = {};
try {
  dep = JSON.parse(readFileSync(new URL("../src/config/deployment.json", import.meta.url), "utf8"));
} catch {
  // no file: flags only
}
const input = {
  keyFactory: opt("--key-factory") ?? dep.keyFactory,
  verifier: opt("--verifier") ?? dep.verifier,
  factory: opt("--factory") ?? dep.factory,
  vault: opt("--vault"),
  txs: { keyFactory: opt("--key-factory-tx") ?? dep.txs?.keyFactory, verifier: opt("--verifier-tx") ?? dep.txs?.verifier, factory: opt("--factory-tx") ?? dep.txs?.factory },
};
let ART;
try {
  ART = JSON.parse(readFileSync(new URL("../src/lib/contracts/artifacts.json", import.meta.url), "utf8")).contracts;
} catch {
  console.log("FAIL src/lib/contracts/artifacts.json is missing. Run: cd contracts && ./setup.sh && forge build --force && cd .. && npm run contracts:artifacts");
  process.exit(1);
}
const result = await verifyDeployment({ ...input, rpc, ART });
for (const l of result.lines) console.log(l);
console.log(result.ok ? "MATCH: these addresses run the contracts from this build." : "MISMATCH: do not trust this deployment.");
process.exit(result.ok ? 0 : 1);
