# impl-02: PQ migration Pod with an SLH-DSA verifier

Alice migrates 100 tokens from A into her post-quantum Pod B.
Later she remembers that Bob still allows A to spend 100 of his tokens.
A can no longer originate ECDSA transactions, so A executes a PQ signed general purpose call that moves Bob's tokens into B.
The timeline is P < T < C < R.
File names mention Phase 1, 2a and 2b for the earlier verifier, baseline and evidence rounds. Those are history only. This file describes the shipped state.

## Scope

- [Spec](../../spec.md), ERC-8373 pin `6c3989e3`, profile `pq_key_binding.v2`, local chain 31337, Osaka fork, gas cap 16,777,216, cutoff C = 1798453417.
- Real: pure SLH-DSA-SHA2-192s verification (FIPS 205, empty context) in Solidity, SHA-256 on precompile 0x02, SHA-512 in Yul, EIP-7702 delegation, CREATE2 Pod factory, local Anchor events, ERC-2612 permit and token transfers.
- Not implemented: PRF (verification does not need it) and the pre-hash variant (rejected).
- Simulated: `SyncGate` freshness gate in `test/MockContracts.sol`, local Anvil chain with snapshot finality and node clock, revert `returnData` from `eth_call`, and the unauthenticated signing time of a permit.
- Statements are canonical JCS with 10 digit Unix seconds. `schema` is `impl02.pq_key_binding.v2`, `secp256k1_pubkey` is `0x` plus 40 hex digits checked against `address(this)`, `pq_pubkey` is 96 lowercase hex digits.
- Key commitment is `sha256(utf8("SLH-DSA-SHA2-192s") || 0x00 || raw_48_byte_pq_pubkey)`. Binding and revocation IDs are the 32 raw bytes of `sha256(JCS(statement))`. Pinned ERC-8373 vectors are not used. The local Anchor contract holds the anchored IDs.
- Test keys are generated locally with OpenSSL and kept in the work directory. Private keys are not in the repository.

### Requirements

| Tool | Exact version |
| --- | --- |
| Forge and Anvil | 1.5.1-stable |
| solc | 0.8.30 (`0.8.30+commit.73712a01.Linux.g++`) |
| OpenSSL | 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026), with SLH-DSA-SHA2-192s |
| Python | 3.15.2, standard library only, no third party packages |

No downloads or installs are needed. Put `forge`, `anvil`, `cast`, `openssl` and `python3` on your path and set `SOLC` to your local solc 0.8.30 binary. The driver finds `cast` and `anvil` through `FOUNDRY_BIN` if set, otherwise in the standard Foundry bin directory.

## Build and deploy

1. From this directory, create a work directory for generated keys and compile.

```sh
export SOLC=/path/to/solc-0.8.30
mkdir -p work
forge clean
forge build --use "$SOLC" -j 1
forge test --use "$SOLC" -j 1
```

2. Run the driver to deploy on a fresh local chain and export a new bundle. The driver starts and stops its own Anvil node on port 8557 with `--hardfork osaka --gas-limit 16777216` and uses the standard Anvil test accounts. It generates fresh SLH-DSA keys into `work/`. Point `--evidence` at a new file outside the repository to keep the shipped bundle untouched. To rerun any branch, use another new file and a free port.

```sh
python3 scripts/phase2b_driver.py --port 8557 --work work --evidence /path/to/new-evidence.json
```

   The driver deploys the test token, Anchor, SLH-DSA verifier, wallet implementation, Pod factory, migration helper and sync gate. A starts with 100 tokens, Bob with 100 tokens and B with 0. Bob approves A for 100 tokens. ABIs are under `out/` after `forge build`. Transaction hashes, receipts and state are in the evidence file.

3. Verify the shipped bundle and your new bundle. The verifier reads only the JSON file, the Python standard library and the local OpenSSL binary. It does not call a node or read contract source. It recomputes transaction hashes, sender and authority recovery, block headers, transaction and receipt roots, blooms, commitments, ECDSA permit recovery, SLH-DSA signatures, log replay, balances, allowances, nonces, binding succession and every control table.

```sh
python3 -I scripts/verify_evidence.py --evidence evidence/phase2b-evidence.json
python3 -I scripts/verify_evidence.py --evidence evidence/phase2b-evidence.json --self-test
python3 -I scripts/verify_evidence.py --evidence /path/to/new-evidence.json
```

Fixtures are checked in. To regenerate them, run `python3 scripts/gen_sha512_kat.py test/fixtures` and `python3 scripts/gen_slh_fixtures.py work test/fixtures` (needs OpenSSL 4.1.1). `scripts/gen_sha512_constants.py` derives the SHA-512 constants from primes.

## Run and verify

### Addresses and checkpoints

Read these fields from the shipped `evidence/phase2b-evidence.json` or from the new file your driver run produced.

- A is `addresses.A`, the first standard Anvil account `0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266`. B is `addresses.B`, the deterministic CREATE2 Pod. Deployed contracts are in `contracts`: `token`, `anchor`, `verifier`, `walletImpl`, `factory`, `migration` and `syncGate`.
- Checkpoints are `checkpoints.P`, `checkpoints.T`, `checkpoints.C` and `checkpoints.R`. P, T and R hold block hash and number, timestamp, finality pin and observed state, which covers balances, allowances, nonces, code, storage and B immutables. `checkpoints.P.exactTransactionBoundary` fixes the P transaction. C holds the cutoff resolution and needs no transaction.
- `anchor.logs` holds every `Anchored` log from deployment through R. `mainChain`, `blocks`, `forkPoints`, `transactions`, `branches` and `gasTable` hold the raw material the verifier recomputes from.
- `bundleDigest` is the sha256 of the canonical JSON of all other fields. The shipped file is 2,304,464 bytes with sha256 `b5b653f332af695ac2c34fba66fe43b9ee5f623e80162b3b656016ca93dd5ba2`.
- `statements` holds exact JCS bytes, content addresses, PQ public keys and commitments. `permits` holds EIP-712 fields, digest and ECDSA values from A.
- `gasTable` lists gas used and room under the cap for every transaction with an SLH-DSA check. `codeHashes` lists the delegation marker, code hashes and B immutables.

To check a value on chain, start a node with the same Osaka hardfork and gas cap and use `cast call` with the address from `contracts` and the ABI from `out/`.
To check it offline, use the verifier commands above.

SLH-DSA signatures are randomised, so each driver run produces new signatures, new gas values and a new bundle digest. The verifier checks whichever file it is given. See [evidence/README.md](evidence/README.md) for the bundle format.

### Results

| Check | Result |
| --- | --- |
| `forge test` | 56 passed, 0 failed (43 verifier, 12 SHA-512 known answer, 1 statement) |
| Shipped bundle | 109 transaction records, 101 distinct transactions, 120 blocks, 2,304,464 bytes |
| PQ checked transactions | 49 recorded, 24 successful |
| Gas of the 24 successful PQ checked calls | 16,137,896 to 16,394,600 |
| Smallest room under 16,777,216 cap | 382,616 gas |
| Failed factory probe through A | 16,759,307 gas, 17,909 gas below the cap |
| Baseline at T and R | At T A holds 0 and B holds 100. At R Bob still holds 100. After settlement B holds 200 and Bob's allowance to A is zero |
| 1000 byte message room | 16,777,216 - 16,421,197 = 356,019 gas |
| `verify_evidence.py` | ACCEPTED, within the limits below |
| `--self-test` | 35 changed copies, 35 distinct rejection reasons |

The 12,000,000 gas stretch target was not reached.

### Independent checks

The shipped bundle records all branches needed for independent review.
Each verdict is recomputed from the bundle, within the limits below, and reported separately from blind findings.

- Second genesis for A is REFUTED as a superseding binding at T. The possession signature is valid, yet the succession rule refuses it once A has a binding tip. B's key commitment and binding ID stay unchanged and a K1 signed payment from B still succeeds.
- The scheduled rotation table settles at `E - 1` for K1 and at `E` for K2 and rejects the other two cells with `ErrBindingMismatch`.
- The synchronization gap branches use the simulated `SyncGate`. All three refuse the call while freshness is unavailable with protected state unchanged. After freshness returns with unchanged balances, allowances and nonces, the retry settles once when K1 remains in force, rejects when K2 has taken over and rejects after revocation.
- The ERC-2612 permit table covers D and D+1. Signing time is UNVERIFIABLE, so only executability at T is checked.
- The re-funding table covers both D+1 states and all four rows each, with eight runs.
- Between P and T, A moves from K1 to K2 while B stays on K1. The branch covers the install, the K1 refusal for A, the K2 claim for A, and B's K1 payment and K2 refusal.

The contracts under `contracts/` are a proof of concept and have not been audited.
`test/MockContracts.sol` holds test fixtures, including `SyncGate` for the gap branches.

## Limits

- The verifier does not run an EVM. Balances, allowances, nonces and binding state at each checkpoint are node observations. Logs are replayed from the stated starting state, without checking that state against a trie root.
- Tool versions, notes, assumptions, inventory and permission descriptions, narrative branch fields and most `codeHashes` entries are taken as given. Untracked event topics are not interpreted.
- Derived branch summaries such as `branches.keyAtP`, `restoredState`, `permitTable.states`, protected state flags, `relayRoutesSupported`, `rotationBothSignatures`, `freshK2State` and `independentBindingAtT` are not separate verdicts.
- Failed call `returnData` comes from an `eth_call` simulation on the same state and is matched by the 4 byte selector. No receipt covers it.
- The Anvil chain, its snapshot finality rule, its clock and the 16,777,216 gas cap are local fixture values. Mainnet behaviour under the cap is not measured. `SyncGate` is a simulated fixture. Block timestamps drive the as-of rule for bindings and revocations.
- Permit signing time is UNVERIFIABLE by construction. Only executability at T is checked.
- Retirement of A's ECDSA origination key and of plain `ecrecover` permit signing at R is assumed. The protocol does not enforce either.
- SLH-DSA verdicts come from the local OpenSSL binary. Keccak, secp256k1 recovery and RLP are implemented in the verifier and checked against known vectors.
- Statement templates, JCS rules and binding succession follow the pinned profile `pq_key_binding.v2` at `6c3989e3`. Reference checkers agree with the pinned text, which does not prove that text is the intended standard.
- Chain id is not a statement field. Statements signed over `sha256(JCS(statement))` can replay on another chain where the same content address is anchored, bounded by each chain's anchor and local wallet state. Execution payloads bind `chainId`, `account`, `bindingId`, `target`, `value`, `calldata`, `nonce` and `expiry`.
- SLH-DSA signatures are randomised, so gas use changes between runs. A call close to the cap can fail on one run and pass on another.
- PodB deployment through A's delegated `execute` exceeds the cap, so the driver deploys B directly while A's legacy key is still trusted. `PodFactory.createPod` is idempotent at its deterministic CREATE2 address and a front run cannot take control. A minimal EIP-1167 proxy might bring `execute(createPod)` under the cap, but that is UNVERIFIED and not implemented.
- Three non blocking verifier gaps remain. A consistent change of `gasUsed` through `gasTable`, receipt, cumulative gas, block gas, receipts root and block hash on a leaf block is accepted. Setting `hasPqSignature` to false on a nonce and binding row drops it from `gasTable` while its signature is still checked. Altering `B_stateAtT.BINDING_ID` in the A rotation branch is accepted because that auxiliary field is not checked.
