# Evidence bundle

`phase2b-evidence.json` is a compact plain JSON file.
All amounts are raw integer token units.
All hashes and hex strings are lowercase.
The file holds no private keys, local paths, user names or machine details.
It holds public observations only.
No verdicts are stored inside it.
The independent verifier recomputes every verdict from the observations.

Format tag: `trusty-pq-migration-evidence/v3`.

Each transaction is stored once.
Its `rawTransaction` is the signed bytes.
The verifier decodes the transaction, recovers the sender, and recovers the EIP-7702 authority where one is present.
The `claimed` object holds what the node reported (sender, recipient, value, nonce, chain ID, gas, type and the keccak of the calldata).
The verifier compares every claimed field with the decoded transaction.
Signatures appear only inside the raw calldata. Payloads are not stored separately.

## Top level fields

| Field | Contents |
| --- | --- |
| `generated` | Format tag, tool versions and serialisation rule |
| `config` | Chain ID, gas cap, cutoff C and C_eff, finality rule, commitment encoding and test vector, declared inventory, permission policy, assumed restrictions at R |
| `addresses` | A, B, Bob, S, Fixture, Relayer and X |
| `contracts` | Token, Anchor, verifier, wallet implementation, factory, migration, sync gate |
| `codeHashes` | EIP-7702 delegation marker, delegation code hash, effective wallet code hash, B and supporting contract code hashes |
| `statements` | Exact JCS statement bytes, `sha256` content address, PQ public keys and commitments for every genesis, rotation and revocation. Signatures are not repeated here |
| `permits` | EIP-712 permit fields, domain separator, struct hash, digest and ECDSA values from A |
| `checkpoints` | P, T, C and R with block hash, finality pin, state, code, balances, allowances, nonces and the P transaction boundary |
| `anchor` | Anchor contract address, event signature, topic0 and every `Anchored` log from deployment through R, each with its transaction and block |
| `mainChain` | Block hashes from block 0 through R, in order |
| `blocks` | Every block that any observation refers to, including main chain, reverted branch blocks and intermediate link blocks. Holds the 21 header fields, ordered transaction hashes and `receiptOverrides` |
| `forkPoints` | Block number and hash of each fork point |
| `branches` | Baseline settlement, second genesis, nonce and binding table, authority change, execution binding, synchronization gaps, permit table, re-funding table, A rotation between P and T, factory gas probe |
| `transactions` | Every transaction of every branch, once. Raw bytes, claimed fields, receipt, label, branch, expected error, `returnData` and its source for every failed call |
| `gasTable` | Gas used and room under the cap for every transaction that performed an SLH-DSA check |
| `bundleDigest` | `sha256` of the canonical JSON of all other fields, sorted keys, compact separators |

## Frozen rules

- ERC-8373 pin `6c3989e3`, profile `pq_key_binding.v2`, algorithm `SLH-DSA-SHA2-192s` pure mode with empty context.
- As-of rule: a binding or revocation counts at a checkpoint only if its `activated_at` is at or before the checkpoint timestamp. The cutoff C does not change A's protocol permissions. A's execution policy requires a fresh PQ authorization at P, T and R.
- Finality rule: on this local development chain, the checkpoint block and its ancestors on the pinned snapshot branch are final for this fixture only. Later activity never affects an earlier decision.
- Key commitment encoding: `sha256(utf8("SLH-DSA-SHA2-192s") || 0x00 || raw_48_byte_pq_pubkey)`. The test vector is in `config.commitmentEncoding.testVector`.
- Binding and revocation IDs are the 32 raw bytes of `sha256(JCS(statement))`.
- Statements use the fixed canonical JCS templates of `PqStatement.sol`. The `secp256k1_pubkey` member holds `0x` plus the 40 hex digits of the account address and is checked against that account.
- Every failed call is simulated on the same state before it is sent. Its `returnData` comes from that simulation, so it is not covered by a receipt. The verifier matches reverts by the 4 byte selector of that data, never by label text.

## Replay

Run these commands from this directory.

```sh
python3 -I ../scripts/verify_evidence.py --evidence phase2b-evidence.json
python3 -I ../scripts/verify_evidence.py --evidence phase2b-evidence.json --self-test
```

The verifier reads only this JSON file, the Python standard library and the local `openssl` binary for SLH-DSA checks.
It recomputes transaction hashes, sender and authority recovery, block headers, transaction and receipt roots, blooms, commitments, ECDSA permit recovery, SLH-DSA signatures, log replay, balances, allowances, nonces, binding succession at P, T and R, and every control table.
The `--self-test` flag mutates a copy of the evidence in 35 distinct ways, reseals the bundle digest and requires 35 distinct rejection reasons.
To generate a fresh bundle, follow the driver command in the parent [README](../README.md).

## Labels

- Real: SLH-DSA-SHA2-192s verification, EIP-7702 delegation, CREATE2 Pod deployment, anchor events, wallet events, EIP-2612 permit and token transfers.
- Simulated: the freshness gate in the synchronization gap branches is a test fixture contract in `test/MockContracts.sol`. It refuses execution before A is reached when `fresh` is false. The gap is labeled `simulatedGap` in the evidence.
- Assumed and UNVERIFIABLE: retirement of A's legacy ECDSA key for transaction origination at R, and retirement of plain `ecrecover` permit signing as A at R. The protocol does not enforce either in this fixture.
- Simulated and UNVERIFIABLE: the signing time of the ERC-2612 permit. A permit carries a nonce and deadline but no authenticated signing timestamp. Only executability at T is checked.
- Not reached: the full PodB deployment through A's delegated `execute` exceeds the 16,777,216 gas cap on Osaka. The evidence records the measured failure.
