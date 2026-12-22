# impl-01 · PQ asset migration on Anvil

Can Alice collect Bob's forgotten allowance after moving her own tokens to B? This builder runs the [migration spec](../../spec.md) at `4195070` on a disposable Prague chain. It includes the Solidity contracts, deployment runner, public controls and a separate raw transaction replay.

**Local experiment only.** EIP-7702 delegation, token transfers and ERC-2612 permits run on Anvil. The runner signs and verifies real ML-DSA-65 messages off chain. Both on-chain binding and wallet checks use **MockKeys** with separate secp256k1 stand-ins. All keys are public test fixtures. Never fund them or deploy this code with real assets.

## Run from a clean checkout

Use Node.js 22.13+ with npm and [Foundry](https://getfoundry.sh/) with Anvil 1.7.1 on PATH. Use the same Anvil version for block hash comparisons. Tested with Node 25.6.0 and Anvil 1.7.1. npm installs the pinned Solidity 0.8.30 compiler. No separate RPC, wallet, environment variables or credentials are needed.

```sh
cd poc/pq-asset-migration/implementations/impl-01
anvil --version
npm ci --ignore-scripts
npm test
npm run replay
npm run regression
```

`npm test` starts its own loopback node on a free port, deploys the contracts, initializes A and B, runs the controls and writes `evidence/`. It exits on a failed assertion and stops the node. Rerun to reset. Copy any evidence you want to keep before rerunning.

`npm run replay` starts a second clean chain and submits the recorded raw transactions without signing them again. It reproduces the snapshot branches and restores them in order, checks receipt status, logs, transaction and block hashes, and checks the state roots at P, T and R. It checks the expected public branches, compares full receipts and failure traces, and verifies detached ML-DSA signatures for genesis, accepted rotations and revocation, the baseline claim and the restored-Bob controls. Expect three matching checkpoints and a final `PASS signed claim and settlement`. This is a builder-supplied replay. Independent checks are welcome.

`npm run regression` checks that replay rejects five deliberately incomplete or inconsistent copies of the evidence. Regenerate evidence with `npm test` after switching commits.

| Baseline | A | B | Bob | Bob → A allowance | A claim nonce |
| --- | ---: | ---: | ---: | ---: | ---: |
| P, Pod created | 100 | 0 | 100 | 100 | 0 |
| T, migrated | 0 | 100 | 100 | 100 | 0 |
| R, before claim | 0 | 100 | 100 | 100 | 0 |
| Settled | 0 | 200 | 0 | 0 | 1 |

## Try the claim yourself

After `npm test`, run `npm run inspect` to pause at R. Choose another stage with `npm run inspect -- P`, `npm run inspect -- T` or `npm run inspect -- settled`. Inspection stops replay at the chosen state. Use `npm run replay` for the full check. To deploy from scratch and leave the settled node running, use `npm start`. Each command prints the local RPC and addresses and stays up until Ctrl+C.

In a second terminal in this directory, replace **PORT** with the port printed by `npm run inspect`. Use only this disposable node. The following checks A's delegation, reads B's balance and Bob's approval, then submits the original signed transaction once. Expect the code to start with `0xef0100`, then reads of 100 and 100 before settlement, 200 and 0 after it.

```sh
export ETH_RPC_URL=http://127.0.0.1:PORT
A=$(node -p "require('./evidence/run.json').addresses.A")
B=$(node -p "require('./evidence/run.json').addresses.B")
BOB=$(node -p "require('./evidence/run.json').addresses.Bob")
TOKEN=$(node -p "require('./evidence/run.json').addresses.token")
cast code "$A"
cast call "$TOKEN" 'balanceOf(address)(uint256)' "$B"
cast call "$TOKEN" 'allowance(address,address)(uint256)' "$BOB" "$A"
RAW=$(node -p "const r=require('./evidence/run.json'); r.history.find(h=>h.receipt?.blockHash===r.settlement.blockHash).raw")
cast rpc evm_setNextBlockTimestamp 1800011001
cast publish "$RAW"
cast call "$TOKEN" 'balanceOf(address)(uint256)' "$B"
cast call "$TOKEN" 'allowance(address,address)(uint256)' "$BOB" "$A"
```

Resubmitting the raw relay transaction would test the relayer's transaction nonce. To test **A's claim nonce**, see the restored-Bob branch in [run.mjs](run.mjs). It funds Bob again and restores his approval after settlement, then uses fresh relay transactions on separate copies of that state.

## What gets deployed

- [Fixture.sol](contracts/Fixture.sol) contains a zero-decimal, fee-free ERC-20 with ERC-2612, MockKeys, GenesisAnchor, the delegated Account, Factory and Pod. The deployer gets 100 reserve tokens for isolated controls. The declared migration inventory is only A's 100 FIX. Bob owns a separate 100. Gas is paid in test ETH.
- Alice directly anchors genesis before delegation. A self-sponsored type-4 transaction delegates to Account and initializes A in the same call. The runner checks the sender, proof, commitment and installed code. Anyone may trigger creation or migration to the fixed Pod. The factory initializes B in its constructor. The runner compares B's runtime against compiled code outside immutable slots and checks the immutable getters before funding. A checks the Pod, key, token and inventory.
- A and B each authorize a single CALL with independent nonce storage. Only the configured FIX token requires a boolean transfer result. Other targets use EVM call success, so confirm their post-state separately. An isolated ERC-721 control checks ownership after each transfer from A to B and then to X. The relay goes directly to A. B has no forwarding, upgrade, guardian, recovery, module or key replacement interface. A's rotation does not change B. A remains subject to the assumptions of the delegated account model.
- GenesisAnchor emits `Anchored(address,bytes32)` from its deployment in block 3. For the fixed update cases, A emits `UpdateAnchored(bytes32)` and the matching wallet event atomically. Anyone can relay a signed update. A permits one scheduled K1 → K2 rotation with both proofs and revocation of the active tip when no rotation is pending. It checks genesis availability on each execution. The outage is simulated by temporarily removing the anchor runtime on an isolated branch.

## Public checks and evidence

[run.mjs](run.mjs) exercises the second genesis, reinitialization, skipped Pod creation, legacy signing versus a K1 payment, a rotation before funding, activation at E−1 and E, missing rotation proofs, unavailable anchor reads and retries, revocation, altered calldata, expiry, a direct attempt by B, Bob revoking his allowance, and the three restored-Bob rows. A separate fixture keeps an outgoing approval of 20 for S. It tests a permit for 7 at D and D+1, then empty, re-funded, revoked and B-source cases on isolated copies.

- `evidence/run.json` includes addresses, checkpoint headers, ordered branch history, signed raw transactions, receipts, failed call traces, statement bytes as UTF-8 strings, proofs, exact signed payloads and settlement. Use branch position and block hash to disambiguate identical transactions across snapshots. `abi.json` contains the compiled interfaces. P, T and R JSON files contain Anvil dumps with file hashes in the bundle. Share all five files together — `run.json`, `abi.json`, `P.json`, `T.json` and `R.json`. The run file pins the ABI and snapshot hashes. Snapshot serialization may vary between fresh builds. Compare the recorded state roots and logs, and use the printed SHA-256 to identify a particular run file.
- Local chain 31337 treats each checkpoint block and its ancestors as final only on that branch. P is the factory transaction boundary. R precedes settlement. C = 1800010000 is local only. Under [ERC-8373 at 6c3989e3](https://github.com/ethereum/ERCs/blob/6c3989e32c3ece7ba84730363a2611f4c25c0f16/ERCS/erc-8373.md), profile `pq_key_binding.v2`, no holder date applies. For the single genesis baseline, C_eff = C. Classical-only artifacts are permitted at P and T and require a PQ companion at R. The execution path always checks a fresh authorization.
- Statement ID = SHA-256 of the sorted, compact UTF-8 JSON for this flat ASCII schema. ML-DSA-65 signs the raw 32-byte ID or execution digest in pure mode with empty context. Commitment = SHA-256 of ASCII `ML-DSA-65:` followed by lowercase public key hex without 0x. K1 uses seed byte 0x01 repeated 32 times and yields `0x0ffc0cc061cdc5ebdf375e268dcdb75dbeeac68b42eeae5cacc0d2bf1b325e1e`. See `statements` for the full vectors.
- The signed digest is `keccak256(abi.encode("Trusty.Call.v1", chainId, executor, bindingId, target, value, data, nonce, expiry))` with types `(string,uint256,address,bytes32,address,uint256,bytes,uint256,uint256)`. See `signed` for the encoded payload, digest, detached signature and mock signature. The target sees A as the spender.

**Scope.** On-chain PQ security and protocol retirement of ECDSA are **UNVERIFIABLE** here. At R the runner stops originating transactions from A and assumes plain ecrecover permits for A are disabled. Anvil enforces neither restriction. This fixture checks a fixed history, not general ERC-8373 admission, arbitrary updates, terminal records or independent proof of synchronization. No production security or PQ gas claim is made.

Please report the commit, tool versions, branch, evidence digest, expected and observed state, and reproduction commands on the PR or via [verifiers](../../verifiers/README.md). These are public controls. Keep formal blind findings private until the [round reveal](../../README.md#first-round).
