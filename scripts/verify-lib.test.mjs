import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { expectedCreation, expectedRuntime, verifyDeployment } from "./verify-lib.mjs";

const A = (n) => `0x${n.toString(16).padStart(40, "0")}`;
const W = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const T = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const ART = JSON.parse(readFileSync(new URL("../src/lib/contracts/artifacts.json", import.meta.url), "utf8")).contracts;
const KF = A(0xaa1);
const VER = A(0xaa2);
const FAC = A(0xaa3);
const VAULT = A(0xbb1);
const TXS = { keyFactory: T(1), verifier: T(2), factory: T(3) };

function chain(over = {}) {
  const codes = {
    [KF]: expectedRuntime(ART, "MLDSAKeyFactory"),
    [VER]: expectedRuntime(ART, "MLDSAVerifier", { FACTORY: KF }),
    [FAC]: expectedRuntime(ART, "QantumxFactory", { VERIFIER: VER, KEY_FACTORY: KF }),
    [VAULT]: expectedRuntime(ART, "QantumxVault", { VERIFIER: VER, FACTORY: FAC }),
    ...over.codes,
  };
  const txs = {
    [TXS.keyFactory]: { input: expectedCreation(ART, "MLDSAKeyFactory"), created: KF },
    [TXS.verifier]: { input: expectedCreation(ART, "MLDSAVerifier", [KF]), created: VER },
    [TXS.factory]: { input: over.factoryInput ?? expectedCreation(ART, "QantumxFactory", [VER, KF]), created: over.factoryCreated ?? FAC },
  };
  return async (method, params) => {
    if (method === "eth_chainId") return over.chainId ?? "0x1237";
    if (method === "eth_getCode") return codes[params[0]] ?? "0x";
    if (method === "eth_call") {
      const d = params[0].data;
      if (d === "0x08c84e70") return over.verifierView ?? W(BigInt(VER));
      if (d === "0x6d5eb954") return W(BigInt(KF));
      if (d === "0xa7c6a100") return W(2);
      if (d.startsWith("0x652b9b41")) return W(over.isVault === false ? 0 : 1);
    }
    if (method === "eth_getTransactionByHash") return txs[params[0]] ? { input: txs[params[0]].input, to: over.to ?? null } : null;
    if (method === "eth_getTransactionReceipt") return txs[params[0]] ? { status: over.status ?? "0x1", contractAddress: txs[params[0]].created } : null;
    throw new Error(method);
  };
}
const run = (over = {}, extra = {}) => verifyDeployment({ keyFactory: KF, verifier: VER, factory: FAC, vault: VAULT, txs: TXS, rpc: chain(over), ART, ...extra });

test("the immutables the checker fills are the constructor arguments", () => {
  assert.deepEqual(ART.MLDSAKeyFactory.immutables, []);
  assert.deepEqual(ART.MLDSAVerifier.immutables.map((i) => i.name).filter((n, i, a) => a.indexOf(n) === i).sort(), ["FACTORY"]);
  assert.deepEqual(ART.QantumxFactory.immutables.map((i) => i.name).filter((n, i, a) => a.indexOf(n) === i).sort(), ["KEY_FACTORY", "VERIFIER"]);
  assert.deepEqual(ART.QantumxVault.immutables.map((i) => i.name).filter((n, i, a) => a.indexOf(n) === i).sort(), ["FACTORY", "VERIFIER"]);
});

test("a faithful deployment matches, vault included", async () => {
  const r = await run();
  assert.equal(r.ok, true, r.lines.join("\n"));
  assert.equal(r.lines.filter((l) => l.startsWith("OK")).length, 10);
});

test("wrong chain, swapped immutables, wrong creation input, wrong views or a foreign vault fail", async () => {
  assert.equal((await run({ chainId: "0x1" })).ok, false);
  assert.equal((await run({ codes: { [FAC]: expectedRuntime(ART, "QantumxFactory", { VERIFIER: A(0xdead), KEY_FACTORY: KF }) } })).ok, false);
  assert.equal((await run({ codes: { [VER]: "0x6000" } })).ok, false);
  assert.equal((await run({ factoryInput: expectedCreation(ART, "QantumxFactory", [A(1), KF]) })).ok, false);
  assert.equal((await run({ factoryCreated: A(9) })).ok, false);
  assert.equal((await run({ status: "0x0" })).ok, false);
  assert.equal((await run({ to: A(5) })).ok, false);
  assert.equal((await run({ verifierView: W(7) })).ok, false);
  assert.equal((await run({ isVault: false })).ok, false);
  assert.equal((await run({ codes: { [VAULT]: expectedRuntime(ART, "QantumxVault", { VERIFIER: VER, FACTORY: A(0xbad) }) } })).ok, false);
  assert.equal((await run({}, { factory: "nope" })).ok, false);
});

test("without creation txs only the runtime is checked (SKIP lines), and an unreachable RPC never passes", async () => {
  const r = await run({}, { txs: {} });
  assert.equal(r.ok, true);
  assert.equal(r.lines.filter((l) => l.startsWith("SKIP")).length, 3);
  const down = await verifyDeployment({ keyFactory: KF, verifier: VER, factory: FAC, rpc: async () => { throw new Error("down"); }, ART });
  assert.equal(down.ok, false);
});
