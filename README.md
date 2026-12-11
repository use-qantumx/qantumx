# Qantumx

Qantumx lets you give another wallet (a phone wallet, a bot, a colleague) a narrow permission over funds you keep in a vault on Robinhood Chain, instead of handing over a key. Each permission, called a mandate, names the delegate, the one contract it may call, the function, an amount per use and per UTC day, and an end date. You sign it with an ML-DSA-65 key (NIST FIPS 204), and the vault contract verifies that signature on chain and checks every limit on every use.

Give another wallet a limited permission, signed with ML-DSA: which contract, how much, until when. The contract enforces every limit.

## Read this before anything else

This repository (https://github.com/use-qantumx/qantumx) holds the code behind https://qantumx.xyz and is published in stages.

- **What is in this repository now.** The Solidity contracts (`QantumxVault`, `QantumxFactory`, `QantumxTerms`) with their Foundry tests, the ML-DSA cross-implementation test (signatures made in Node with `@noble/post-quantum`, verified by the Solidity verifier), the scripts that sign test digests and write the fixtures, the compiled contract artifacts, and `verify-deployment`, which compares bytecode on Robinhood Chain with this build.
- **What the live site runs that is not in this repository yet.** The website itself: the pages for the vault, writing and signing a mandate, reading a mandate, the delegate view, the signed-mandate check, the evidence page, the API routes, the RPC relay, the wallet dialog and the browser key storage. Those files are added here in later stages.
- **Contracts are live on Robinhood Chain** (deployed 8 Dec 2026, block 133202578, source verified on Blockscout). `src/config/deployment.json` holds the addresses and creation transactions, and `npm run verify-deployment` reports MATCH for all three.
- **What nothing here claims.** ML-DSA-65 is designed to resist attacks from large quantum computers; that protects the vault's authority (new mandates, revocations, withdrawals). The delegate still spends through an ordinary wallet within the limits you set. Nothing here guarantees the safety of funds, and $QANTUMX has no promised value.

## Layout

| Path | What it is |
|---|---|
| `contracts/src/` | `QantumxVault.sol` (the vault), `QantumxFactory.sol` (creates and indexes vaults), `QantumxTerms.sol` (mandate terms, digests and refusal reasons). |
| `contracts/test/` | Foundry tests: vault unit and fuzz tests, invariants, the ML-DSA cross-implementation test with its fixture, real ML-DSA signatures through ffi, and two fork tests. |
| `contracts/setup.sh` | Fetches the pinned verifier and test libraries into `contracts/lib/` (not committed). |
| `scripts/` | `mldsa-sign.mjs` and `mldsa-fixtures.mjs` (ML-DSA signing for the tests), `contracts-artifacts.mjs` (writes or checks the artifacts), `verify-deployment.mjs` and `verify-lib.mjs` with its test. |
| `src/lib/contracts/artifacts.json` | ABI, creation and runtime bytecode of this build, used by `verify-deployment`. |
| `src/config/deployment.json` | Robinhood Chain addresses, creation transactions and start block of the deployment. |

## Run the tests

Fork https://github.com/use-qantumx/qantumx or use **Code > Download ZIP**, then, with Node.js 20 or newer:

```
npm install
npm test
```

Contracts use [Foundry](https://book.getfoundry.sh/):

```
cd contracts
bash setup.sh
forge test --ffi
```

`setup.sh` fetches the pinned ML-DSA verifier and its dependencies into `contracts/lib/`. `--ffi` lets the tests call `scripts/mldsa-sign.mjs` to produce real ML-DSA signatures, so run `npm install` first. The two fork tests need a Robinhood Chain RPC: `forge test --ffi --match-contract Fork --fork-url <rpc> --evm-version cancun`.

To check that `src/lib/contracts/artifacts.json` is exactly what these sources compile to: `cd contracts && forge build --force && cd .. && npm run contracts:artifacts -- --check`.

### What was checked for this snapshot

8 Dec 2026 (UTC), Node.js 25.8.2, forge 1.5.1, on these files only (a fresh copy, `npm ci`): `npm test` 4 pass, 0 fail; `forge test --ffi --no-match-contract Fork` 41 passed, 0 failed (vault unit and fuzz 27, digest vector 1, invariants 4, ML-DSA cross-implementation 5, real ML-DSA signatures 4); `npm run contracts:artifacts -- --check` reports that `artifacts.json` matches the forge build. Not run for this snapshot: the two fork tests (they need a Robinhood Chain RPC) and transactions on Robinhood Chain mainnet. Run later the same day against mainnet: `npm run verify-deployment` MATCH for the three deployed contracts.

## Look at the site

The site runs at https://qantumx.xyz. Its code lands in this repository in a later stage.

## Contracts

| Contract | Address | Explorer |
|---|---|---|
| MLDSAKeyFactory | `0x0326944c44e407f7923e14851c0bf0d6098c0f35` | [Blockscout](https://robinhoodchain.blockscout.com/address/0x0326944c44e407f7923e14851c0bf0d6098c0f35?tab=contract) |
| MLDSAVerifier | `0x0d83d8703126c759a9fbfd0bcc1f1e5cccf4da52` | [Blockscout](https://robinhoodchain.blockscout.com/address/0x0d83d8703126c759a9fbfd0bcc1f1e5cccf4da52?tab=contract) |
| QantumxFactory | `0x19e210df674fcce1eb6a20d92b9f00f9f2fb77a2` | [Blockscout](https://robinhoodchain.blockscout.com/address/0x19e210df674fcce1eb6a20d92b9f00f9f2fb77a2?tab=contract) |
| QantumxVault (one per key) | created through the factory | — |

`QantumxVault` holds deposited ETH and tokens and answers only to one ML-DSA-65 public key: registering a mandate, revoking, withdrawing and rotating the key each need that key's signature over an EIP-712 digest, verified on chain. A delegate's use is checked against the mandate's target, function, pinned recipient, per-use and per-day amounts, use count and end date; anything outside is refused with reason bits. The vault has no owner address, no admin, no pause, no proxy and no upgrade path. `QantumxFactory` creates vaults and indexes them; it has no owner, no fee and no power over any vault. `MLDSAVerifier` and `MLDSAKeyFactory` are deployed unchanged from skalenetwork/mldsa-solidity at commit `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf`.

## Verify a deployment

```
npm run verify-deployment -- --key-factory 0x.. --verifier 0x.. --factory 0x.. \
  [--key-factory-tx 0x..] [--verifier-tx 0x..] [--factory-tx 0x..] [--vault 0x..]
```

Without flags it reads `src/config/deployment.json`. The script compares the bytecode on Robinhood Chain with the build in this repository (immutables filled with the given addresses), checks each creation transaction, and prints MATCH or the first difference. `VERIFY_RPC_URL` in your shell picks another RPC.

## Add the network to your wallet

| Field | Value |
|---|---|
| Network | Robinhood Chain |
| Chain ID | 4663 |
| Currency | ETH |
| RPC | https://rpc.mainnet.chain.robinhood.com |
| Explorer | https://robinhoodchain.blockscout.com |

## Data sources and limits

- `verify-deployment` reads Robinhood Chain over JSON-RPC (the public endpoint, or `VERIFY_RPC_URL`): chain id, deployed code and creation transactions. When the RPC does not answer, it reports FAIL instead of guessing.
- The fork tests read Robinhood Chain state (USDG and a launchpad curve) through the RPC you pass.

## Token

$QANTUMX is the Qantumx token on Robinhood Chain. Contract address on Robinhood Chain: `0x26124238452094c3502ba86f4175a8d01df48435` (also shown on https://qantumx.xyz/token). It has no promised value. Token features are a concept: none of the contracts here require holding it.

## Deploy your own

Contracts: deploy `MLDSAKeyFactory()`, then `MLDSAVerifier(keyFactory)`, then `QantumxFactory(verifier, keyFactory)`, built with the settings in `contracts/foundry.toml`. Put the addresses, the first block and the creation transactions into `src/config/deployment.json`, then run `npm run verify-deployment`. No environment variables are needed for this stage; `VERIFY_RPC_URL` is optional (an `https://…` RPC URL).

## Contributing

Fork the repository, branch from `main`, and run `npm test` and `bash setup.sh && forge test --ffi` in `contracts/` before opening a pull request. For a bug, open an issue with the expected and actual behavior and minimal steps. Keep private keys, seed phrases and environment values out of issues.

## Security

Please do not open a public issue for a suspected vulnerability. Use GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. The Qantumx contracts and the scripts in this repository are in scope; wallets, RPC providers, explorers, launchpads and the upstream ML-DSA verifier are not (report those to their maintainers). There is no bug bounty.

## Notices and license

This project's original code is released under the [MIT License](LICENSE). The on-chain ML-DSA verifier comes from skalenetwork/mldsa-solidity (MIT), fetched at a pinned commit by `contracts/setup.sh` and used unchanged; test signing uses @noble/post-quantum (MIT). npm dependencies keep their own licenses. The Qantumx name, logo and artwork belong to the project and are not licensed for reuse as a brand.
