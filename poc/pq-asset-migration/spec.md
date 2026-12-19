# PQ Asset Migration Pod

**Draft v0.1 · Request for comments**

Can Alice move her assets from a legacy account into a Pod that only her post-quantum (PQ) key controls, even if someone later obtains her old key?

This draft defines one migration scenario for the [blind exercise](README.md). Implementations can use different factories, account contracts and signature verifiers. They share the same starting conditions, authorization rules and observable outcomes.

## Starting conditions

Alice controls a legacy EOA at address A and a separate PQ key K. Her ECDSA key is still trusted during setup. The exercise assumes a single EVM test chain. A and the destination Pod B are distinct addresses on that chain.

For a minimal reproducible case, give A 100 units of a standard, fee-free test ERC-20 and grant a test spender S an allowance of 20 units from A. Record the token address, decimals and raw amounts. Pay gas separately. Before starting, agree on the asset inventory and permission policy. Completeness covers only that inventory.

## Migration flow

1. **Bind the key.** Anchor an [ERC-8373](https://eips.ethereum.org/EIPS/eip-8373) binding between A's signing identity and K. Record how the classical key maps to A. Pin the ERC revision, binding profile, anchor and verification policy. Verify proof of possession and resolve the applicable binding before provisioning B. Stop if the binding is ambiguous, invalid or cannot be established. The anchoring transaction is the classical proof of possession, so A's own ECDSA key sends it (`tx.from` is A), directly rather than through a relayer or bundler, and before the delegation in step 2. Verifiers check the sender; the genesis binding is also signed by K (ERC-8373, *Anchoring and proof-of-possession*).
2. **Enable smart account behavior at A.** Alice authorizes an [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation to wallet code. A keeps its address and its original ECDSA authority. Record the delegation target and code hash.
3. **Create the child Pod.** Through A, call a factory that deploys and initializes B atomically. B must use the same K identified in step 1 as its sole signing authority. Before funding B, independently compare the installed key and deployed logic with the intended configuration. Neither A nor the factory gets continuing control. A later change to A's delegation or binding alone must never change B's authority.
4. **Move the assets.** Transfer the declared inventory from A to B. Record transaction receipts and balance changes. Mark a partial transfer as incomplete. Before retrying, reconcile the remaining amount against the original inventory.
5. **Freeze the observation point.** Record a finalized block T by chain ID, block number and block hash after migration. Use a local snapshot for a development chain. Run each follow-up action on a fresh fork or copy of T so that one test cannot change another's result.

ERC-8373 supplies evidence about the signing identity. B's account code enforces transaction authorization. A may still originate ECDSA transactions. The security claim concerns control of B and the migrated assets.

## What must hold at T?

| Question | Expected behavior of a conforming Pod |
| --- | --- |
| Did the assets move? | A holds 0 and B holds 100 test tokens. Reconcile both balances with the transfer receipt and the starting inventory. |
| Does K work? | A valid K-authorized payment of 1 token from B to a test recipient succeeds on a fork. Record signature validation and the actual balance change separately. |
| What can A still do? | The legacy key alone cannot spend from B, replace K, install a module, upgrade B or regain control through recovery. Check delegated and administrative paths as well as ordinary payments. |
| What survived? | S may retain its 20-token allowance **from A**. Its allowance from B must be zero and it cannot spend B's tokens. Report the residual exposure if A is funded again. |
| What does the binding prove? | Report the ERC-8373 result at T separately from B's effective control. A binding record alone cannot establish recovery safety. |

For extra permissions, declare **keep**, **revoke** or **require fresh authorization** for each before testing. Distinguish existing approvals, outstanding signed permits and new authorizations the legacy key can issue. Record whether a permit is executable at T separately from when it was signed. Signing time can be unknown.

A rejected payment establishes only that one path failed. Document which recovery, upgrade, delegation and module paths were inspected. Missing evidence for a control path leaves the broader claim unverifiable.

## Signature scope

The account verifier may be a mock for the first run. Label the binding and account verifier separately as real or simulated. A mock can test key selection and authorization flow. Mark any cryptographic claim dependent on a mock as **UNVERIFIABLE**. Report real PQ verification costs only when measured.

## Proposed controls for the first round

### Which key did B install?

Include a checkpoint **P** in the evidence bundle after step 3 and before the first transfer to B. Provide a snapshot or enough data to replay that exact transaction boundary. At P, match the algorithm and public key from step 1 against B's active verifier code and configuration. If B stores a key commitment, specify how to recompute it.

Read B's configuration again at T. If A's binding rotates from K1 to K2 between P and T and B authorizes no change, B should still use K1. If the evidence at P is inconclusive, report **UNVERIFIABLE** for the installation claim. Assess current control at T separately.

### When does an outstanding permit expire?

For this control, use a fee-free [ERC-2612](https://eips.ethereum.org/EIPS/eip-2612#specification) token. At T, S has an allowance of 20 from A and zero from B. Use one valid, unsubmitted permit from A granting S 7 tokens, with nonce `n = nonces(A)` and a deadline D later than T's block timestamp.

Use the same signed permit on two fresh local copies of T with controlled block timestamps in Unix seconds. Submit it once per copy and compare the resulting states at D+1 with no other token activity.

| First submission | Call result | allowance(A, S) at D+1 | nonces(A) at D+1 | allowance(B, S) at D+1 |
| --- | --- | --- | --- | --- |
| At D | Succeeds and emits `Approval(A, S, 7)` | 7 | n+1 | 0 |
| At D+1 | Reverts | 20 | n | 0 |

The deadline limits when the permit can be used. An allowance already granted at D persists at D+1. Evaluate executability at T using T's own timestamp and state. Without independent evidence, report the signing time as **UNVERIFIABLE**.

## Open questions for reviewers

- Which ERC-8373 revision, profile, anchor evidence and cutoff policy should both teams use? How should an independent verifier reproduce the mapping from A to K and from K to B's installed verifier?
  - *Proposed (babyblueviper1):* pin ERC-8373 at ethereum/ERCs `6c3989e3` (#2361 merged), profile `pq_key_binding.v2`, decided **as of T**: only bindings and revocations anchored at or before T count (`cutoff_enforce.as_of()` in `assets/erc-8373`). Anchor evidence = the anchoring transaction's position `(chainId, blockNumber, transactionIndex, logIndex)` plus its receipt. Signatures per `check_signatures.mjs`: FIPS 204/205 pure mode, empty context, message recomputed from the statement, key resolved from the authenticated bindings, never taken from the envelope. A verifier reproduces A to K from the binding chain with those two checkers; K to B's installed verifier is not something 8373 says, so it needs B's code or bytecode at T plus a K-signed test operation (the "Does K work?" row).
  - *Addition (Echo-Merlini, for the ERC-8373 authors):* at this revision the `algorithm` field admits ML-DSA-44/65/87 and the twelve SLH-DSA parameter sets, but the conformance vectors cover ML-DSA-65 and SLH-DSA-SHA2-192s only, so round-1 builds should use one of those two. leanSPHINCS needs ethereum/ERCs#2379 and a later pin. For checkpoint P, the ERC's *Relation to EIP-8298* already states the check: if the migration records a commitment to the PQ key, a verifier compares it with the genesis binding's `pq_pubkey`.
- Which recovery classes can ERC-8373 cover, and which checks require separate wallet evidence?
  - *Proposed (babyblueviper1):* 8373 decides which key a verifier accepts for signed statements at T, including rotation, revocation and terminal (retired) records; since #2361 a stolen classical key alone cannot retire an identity. It says nothing about account-level recovery: guardians, modules, 7702 re-delegation or upgrade paths in B are wallet evidence, checked against B's code at T.
  - *Addition (Echo-Merlini, for the ERC-8373 authors):* in this POC A is a plain EOA, so the binding's subject names no registry and terminal records do not apply: its terminal history is empty by construction (*Where terminal records are anchored*). What limits the legacy key here is rotation and revocation. A rotation is signed by the predecessor's PQ key and a revocation by the revoked binding's PQ key (*Signature verification*, role table), so the ECDSA key alone can neither rotate nor revoke A's binding. A second genesis for A, anchored with the legacy key and a different PQ key, is refused once A has a tip (*Succession of ownership*; *Successor admission*, step 3, the chain rule applied at admission). Suggested attacker control: that second genesis, expected REFUTED by an 8373 verifier at T, with B's authority unchanged.
- Should we include an outstanding permit in the shared fixture or keep it as a follow-up case?
  - *Proposed (babyblueviper1):* include one outstanding ERC-2612 permit in the shared fixture, not a follow-up case. It is the cleanest shared instance of the rule this draft already states ("Record whether a permit is executable at T separately from when it was signed. Signing time can be unknown") and it is exactly the (2)/(3) boundary from today's damon thread (Merlini): a permit carries a nonce and deadline but no authenticated signing timestamp, so an unanchored permit's signing time is UNVERIFIABLE by construction, the same non-retroactivity posture `as_of()` already applies to bindings in `assets/erc-8373`. Report executability-at-T and signing-time-UNVERIFIABLE as two separate rows per the table above, never collapsed into one verdict. Pavlo's boundary case (block timestamp == deadline, still valid) attaches as a sub-case on the same fixture rather than a second one. Whether S's policy table (keep/revoke/require fresh authorization) invalidates the permit by deadline or nonce is a wallet-policy choice the fixture records, not something the observation needs to assume.
