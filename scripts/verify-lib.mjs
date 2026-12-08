// Checks behind `npm run verify-deployment` (pure: the caller passes the RPC function, so the rules are unit tested).
//
// How it decides that the addresses run this repository's build:
//   - MLDSAKeyFactory has no constructor arguments and no immutables: runtime and creation input must equal this build.
//   - MLDSAVerifier(keyFactory) and QantumxFactory(verifier, keyFactory) carry their constructor arguments as immutables:
//     the runtime must equal this build everywhere except those byte ranges, the ranges must hold exactly the given
//     addresses, and the creation input must equal this build's creation code followed by the ABI-encoded arguments.
//   - A vault (optional) must match QantumxVault the same way (VERIFIER, FACTORY) and factory.isVault(vault) must be true.

export const CHAIN_ID = 4663;
const SEL = {
  VERIFIER: "0x08c84e70",
  KEY_FACTORY: "0x6d5eb954",
  FACTORY: "0x2dd31000",
  vaultCount: "0xa7c6a100",
  isVault: "0x652b9b41",
};

const isAddr = (a) => typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a);
const isTx = (h) => typeof h === "string" && /^0x[0-9a-fA-F]{64}$/.test(h);
const isHex = (h) => typeof h === "string" && /^0x[0-9a-fA-F]*$/.test(h);
const word = (addr) => addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");

/** Runtime of `name` with each immutable filled from `values` (name -> address). */
export function expectedRuntime(ART, name, values = {}) {
  const c = ART[name];
  let hex = c.runtime.toLowerCase().slice(2);
  for (const im of c.immutables) {
    const v = values[im.name];
    if (!isAddr(v)) throw new Error(`${name}: no value for immutable ${im.name}`);
    const start = im.start * 2;
    hex = hex.slice(0, start) + word(v) + hex.slice(start + im.length * 2);
  }
  return `0x${hex}`;
}

export const expectedCreation = (ART, name, args = []) => ART[name].creation.toLowerCase() + args.map(word).join("");

/** input: { keyFactory, verifier, factory, vault?, txs: { keyFactory, verifier, factory }, rpc, ART }. Returns { ok, lines }. */
export async function verifyDeployment({ keyFactory, verifier, factory, vault, txs = {}, rpc, ART }) {
  const lines = [];
  let failed = false;
  const ok = (m) => lines.push(`OK   ${m}`);
  const fail = (m) => {
    failed = true;
    lines.push(`FAIL ${m}`);
  };
  const done = () => ({ ok: !failed, lines });

  try {
    const id = await rpc("eth_chainId", []);
    if (Number(BigInt(id)) !== CHAIN_ID) {
      fail(`chain id ${id}, expected ${CHAIN_ID}`);
      return done();
    }
    ok(`chain id ${CHAIN_ID} (Robinhood Chain)`);
  } catch (e) {
    fail(`chain id unreadable: ${e.message}`);
    return done();
  }
  for (const [k, v] of Object.entries({ keyFactory, verifier, factory })) {
    if (!isAddr(v)) {
      fail(`give --${k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())} <address>`);
      return done();
    }
  }

  const units = [
    { name: "MLDSAKeyFactory", at: keyFactory, imm: {}, args: [], tx: txs.keyFactory },
    { name: "MLDSAVerifier", at: verifier, imm: { FACTORY: keyFactory }, args: [keyFactory], tx: txs.verifier },
    { name: "QantumxFactory", at: factory, imm: { VERIFIER: verifier, KEY_FACTORY: keyFactory }, args: [verifier, keyFactory], tx: txs.factory },
  ];
  if (isAddr(vault)) units.push({ name: "QantumxVault", at: vault, imm: { VERIFIER: verifier, FACTORY: factory }, args: null, tx: null });

  for (const u of units) {
    try {
      const code = await rpc("eth_getCode", [u.at, "latest"]);
      if (!isHex(code) || code.length <= 2) throw new Error(`no code at ${u.at}`);
      const want = expectedRuntime(ART, u.name, u.imm);
      const filled = Object.entries(u.imm).map(([k, v]) => `${k}=${v}`).join(", ");
      if (code.toLowerCase() === want) ok(`${u.name} at ${u.at}: runtime matches this build byte for byte${filled ? ` with ${filled}` : ""}`);
      else fail(`${u.name} at ${u.at}: runtime differs from this build${filled ? ` (expected ${filled})` : ""}`);
    } catch (e) {
      fail(`${u.name}: ${e.message}`);
    }
    if (u.args === null) continue;
    if (!isTx(u.tx)) {
      lines.push(`SKIP ${u.name}: no creation tx given; runtime checked only`);
      continue;
    }
    try {
      const [t, rc] = await Promise.all([rpc("eth_getTransactionByHash", [u.tx]), rpc("eth_getTransactionReceipt", [u.tx])]);
      if (!t || !rc) fail(`${u.name}: creation tx ${u.tx} not found`);
      else if (rc.status !== "0x1") fail(`${u.name}: creation tx failed`);
      else if (String(rc.contractAddress ?? "").toLowerCase() !== u.at.toLowerCase()) fail(`${u.name}: tx created ${rc.contractAddress}, not ${u.at}`);
      else if (t.to) fail(`${u.name}: tx has a recipient, not a deployment`);
      else if (String(t.input).toLowerCase() === expectedCreation(ART, u.name, u.args)) ok(`${u.name}: creation input is this build's creation code + its constructor arguments`);
      else fail(`${u.name}: creation input differs from this build`);
    } catch (e) {
      fail(`${u.name}: creation tx unreadable: ${e.message}`);
    }
  }

  try {
    const [v, kf, n] = await Promise.all([
      rpc("eth_call", [{ to: factory, data: SEL.VERIFIER }, "latest"]),
      rpc("eth_call", [{ to: factory, data: SEL.KEY_FACTORY }, "latest"]),
      rpc("eth_call", [{ to: factory, data: SEL.vaultCount }, "latest"]),
    ]);
    if (isHex(v) && v.slice(-40) === verifier.toLowerCase().slice(2) && isHex(kf) && kf.slice(-40) === keyFactory.toLowerCase().slice(2) && isHex(n) && n.length === 66) {
      ok(`QantumxFactory.VERIFIER() and KEY_FACTORY() answer the given addresses; vaultCount() = ${BigInt(n)}`);
    } else fail("QantumxFactory views did not answer as expected");
  } catch (e) {
    fail(`factory views unreadable: ${e.message}`);
  }
  if (isAddr(vault)) {
    try {
      const r = await rpc("eth_call", [{ to: factory, data: SEL.isVault + word(vault) }, "latest"]);
      if (isHex(r) && BigInt(r) === 1n) ok(`QantumxFactory.isVault(${vault}) = true`);
      else fail(`QantumxFactory.isVault(${vault}) is not true`);
    } catch (e) {
      fail(`isVault unreadable: ${e.message}`);
    }
  }
  return done();
}
