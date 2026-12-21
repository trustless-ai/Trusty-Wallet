# PQ Asset Migration Pod

**Draft v0.1 · Request for comments**

Alice moves her known assets from account A to a post-quantum (PQ) Pod B. Months later, she remembers that Bob had approved A to spend 100 of his tokens. By then, A can no longer originate ECDSA transactions. Can Alice use the binding she established before migration and a fresh PQ signature to collect those tokens into B?

A supports general-purpose calls authorized by Alice's PQ key. The first exercise uses an ERC-20 allowance because the token must see A as the spender. Future calls could exercise other rights tied to A's address. B remains under its own PQ authorization throughout.

This draft defines one migration scenario for the [blind exercise](README.md). Implementations can use different factories, account contracts and signature verifiers. They share the same starting conditions, authorization rules and observable outcomes.

## Starting conditions

Alice controls a legacy EOA at address A and a separate PQ key K. Her ECDSA key is still trusted during setup. The exercise assumes a single EVM test chain. A and the destination Pod B are distinct addresses on that chain.

Use a standard fee-free test ERC-20. Record its address, decimals and raw amounts. Pay gas separately.

- Alice holds 100 tokens at A. B starts empty. Only Alice's 100 tokens belong to the migration inventory.
- Bob holds another 100 tokens. We use `Bob` for his address. Before step 1, Bob calls `approve(A, 100)` in token units. He can revoke this allowance. Record it in the fixture but leave it unused during migration. B has no allowance from Bob.
- Agree on the inventory and permission policy before the run. Completeness covers only the declared inventory. The test spender S appears only in the separate outgoing permission control below.

## Round 1 verification rules

Use [ERC-8373 at 6c3989e3](https://github.com/ethereum/ERCs/blob/6c3989e32c3ece7ba84730363a2611f4c25c0f16/ERCS/erc-8373.md) with `pq_key_binding.v2`. Before building cases, fix one exact cutoff `C` (Unix seconds) in the shared round configuration and freeze it with the spec. Every team uses that same value for every decision. The round cannot start with C unset. Schedule the baseline so that **P < T < C < R** by block timestamp.

| Point | What to observe |
| --- | --- |
| P | B has been initialized and has yet to receive funds. |
| T | The declared migration is complete. |
| C | The verifier's cutoff for classical-only artifacts. This timestamp does not change A's protocol permissions. |
| R | A's legacy transaction origination is disabled and Alice is about to claim the forgotten allowance. |

At P, T and R, independently resolve A's binding history through that position for an artifact anchored at the checkpoint timestamp. Report the binding state, governing `content_address` and `pq_pubkey` where available, profile, C, holder date H if applicable, effective cutoff `C_eff`, finality rule and checkpoint. For an in-force binding, state whether a classical-only artifact is acceptable (before `C_eff`) or a valid PQ companion is required (at or after it). Compare the result with A's stored binding separately. A's execution policy always requires a fresh PQ authorization for this call path, even before the cutoff.

### Finality and stage ordering

- On Ethereum, supply the finalized checkpoint and evidence that each relevant block is on its finalized chain. Apply this rule at P, T and R to every anchor used. A dependency that lacks finality yields **UNVERIFIABLE** pending finalization.
- On a local development chain, pin a snapshot hash and block reference for each checkpoint. Treat the checkpoint block and its ancestors on that snapshot's branch as final for the fixture only. Preserve transaction order within a block. Later activity must never affect an earlier decision.
- Contracts must enforce the prerequisites for each operation they control. The migration flow must verify B's initialization and key before funding it, and A must validate the binding and fresh claim before settlement. Record who enforces each check. The test runner must confirm the preceding state transition before advancing. Test skipped prerequisites on fresh copies and record rejection and unchanged protected state. Finality governs the evidence used for reporting. Dependent calls may execute atomically in order.

### Evidence for independent verification

Provide chain ID, block number, hash and timestamp for P, T and R, plus the exact transaction boundary for P. For every genesis, rotation or revocation anchored through R, supply the exact `JCS(statement)` bytes, raw anchoring transaction, receipt, block header, applicable signatures and `(chainId, blockNumber, transactionIndex, logIndex)`. Freeze the anchor contract, deployment block and event signature for each fixture. Supply all matching logs from deployment through R and enough chain data for independent replay, or designate a pinned, replayable local history as authoritative for that fixture. If coverage is incomplete, qualify results as applying only to the supplied statements. Identify missing evidence and mark affected claims **UNVERIFIABLE**.

If B uses a key commitment, freeze its hash function, algorithm identifier, byte encoding, field order and a test vector before the run. At P, compare the independently recomputed commitment byte for byte with the supplied value. Separately verify that B actually stores and enforces it using the deployed code, configuration and state at P.

### Round 1 events and checkpoints

Use these shared event signatures for the POC. They describe local wallet actions. The ERC-8373 anchor retains its own event format.

```solidity
// Emitted by A, including when running delegated code.
event BindingInitialized(bytes32 indexed bindingId, bytes32 keyCommitment);
event BindingRotated(bytes32 indexed previousId, bytes32 indexed bindingId, bytes32 keyCommitment);
event BindingRevoked(bytes32 indexed bindingId, bytes32 indexed revocationId);
event ClaimExecuted(bytes32 indexed bindingId, uint256 indexed nonce, address indexed target, bytes32 payloadHash);

// Emitted by the factory.
event PodCreated(address indexed account, address indexed pod, bytes32 indexed bindingId, bytes32 keyCommitment);
```

Emit one event per successful transition. Binding and revocation IDs are the 32 raw bytes of the corresponding ERC-8373 statement's `content_address`. Freeze the algorithm-aware commitment encoding and test vector for both A and the factory. The evidence bundle must map each ID to its statement and each commitment to its algorithm and public key.

- **Initialization and updates.** A emits `BindingInitialized` after installing the verified binding. A rotation links the previous and new IDs after updating the commitment. Revocation identifies the affected binding and the revocation statement after disabling that binding. Record both the anchor position and the local update position, even if they differ.
- **P.** The factory emits `PodCreated(A, B, bindingId, keyCommitment)` after initializing B. Compare the reported values to A and B's actual state at P. If B uses a different internal representation, supply its decoding rule.
- **T.** Reconcile the declared inventory against token `Transfer` logs, receipts and balances. A single transfer cannot establish completeness. Use `Approval` records and allowance reads for permissions.
- **C.** Compare anchor timestamps with the configured cutoff. Crossing C requires no transaction or wallet event.
- **R and settlement.** R is the pre-claim snapshot. Capture A's code, binding and nonce at R. After successful execution, A emits `ClaimExecuted` with the binding ID and nonce consumed, the call target and `keccak256` of the exact signed execution payload bytes before any signature wrapper. Supply those bytes. For the allowance case the target is the token contract. Link the later receipt to R and verify the token transfer and post-settlement state separately. Use that state for the replay control.

Collect logs from the declared emitters from deployment (A's first initialization for its local events) through R, then append the execution receipts for each test branch separately. Record chain ID, block hash and number, transaction hash and index, log index and emitter. Replay in block, transaction and log order. Compare local events with storage and independently resolved anchor history at each checkpoint. Report gaps or divergence explicitly. For reverted calls, use the failed receipt and trace or equivalent evidence. Reverted logs do not persist.

## Migration flow

1. **Bind the key.** Anchor an [ERC-8373](https://eips.ethereum.org/EIPS/eip-8373) binding between A's signing identity and K. Record how the classical key maps to A. Pin the ERC revision, binding profile, anchor and verification policy. Verify proof of possession and resolve the applicable binding before provisioning B. Stop if the binding is ambiguous, invalid or cannot be established. The anchoring transaction is the classical proof of possession, so A's own ECDSA key sends it (`tx.from` is A), directly rather than through a relayer or bundler, and before the delegation in step 2. Verifiers check the sender; the genesis binding is also signed by K (ERC-8373, *Anchoring and proof-of-possession*).
2. **Initialize A while its legacy key is trusted.** Alice authorizes [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation to wallet code. After step 1 succeeds, authenticate the initialization and pin the verified binding ID (`sha256(JCS(statement))`), algorithm and PQ public-key commitment in A's own storage. Prevent reinitialization through the delegated code. Record the delegation target, code hash, commitment encoding, initial state and who verified the binding. Ordinary delegation still leaves A's ECDSA authority active.
3. **Create the child Pod.** Through A, call a factory that deploys and initializes B atomically. B must use the same K identified in step 1 as its sole signing authority. Before funding B, independently compare the installed key and deployed logic with the intended configuration. Neither A nor the factory gets continuing control. A later change to A's delegation or binding alone must never change B's authority.
4. **Move the assets.** Transfer the declared inventory from A to B. Record transaction receipts and balance changes. Mark a partial transfer as incomplete. Before retrying, reconcile the remaining amount against the original inventory.
5. **Freeze the observation point.** Record a finalized block T by chain ID, block number and block hash after migration. Use a local snapshot for a development chain. Run each follow-up action on a fresh fork or copy of T so that one test cannot change another's result.

ERC-8373 supplies evidence about the signing identity. B's account code enforces transaction authorization. At T, A may still originate ECDSA transactions. Step 6 sets the assumptions for the later claim. The security claim concerns control of B and the migrated assets.

## What must hold at T?

| Question | Expected behavior of a conforming Pod |
| --- | --- |
| Did the assets move? | A holds 0 and B holds 100 test tokens. Reconcile both balances with the transfer receipt and the starting inventory. |
| Does K work? | A valid K-authorized payment of 1 token from B to a test recipient succeeds on a fork. Record signature validation and the actual balance change separately. |
| What can A still do? | The legacy key alone cannot spend from B, replace K, install a module, upgrade B or regain control through recovery. Check delegated and administrative paths as well as ordinary payments. |
| Did the incoming allowance survive? | Bob still holds 100 tokens. Bob has authorized A for 100 and B for zero. No part of Bob's balance moved during migration. |
| What does the binding prove? | Report the ERC-8373 result at T separately from B's effective control. A binding record alone cannot establish recovery safety. |

For extra permissions, declare **keep**, **revoke** or **require fresh authorization** for each before testing. Distinguish existing approvals, outstanding signed permits and new authorizations the legacy key can issue. Record whether a permit is executable at T separately from when it was signed. Signing time can be unknown.

A rejected payment establishes only that one path failed. Document which recovery, upgrade, delegation and module paths were inspected. Missing evidence for a control path leaves the broader claim unverifiable.

## Continue the migration flow · Claim the forgotten allowance

6. **Prepare the post-migration environment.** On a copy of T, preserve A's address, executor, binding and nonce state. For R, assume the legacy key can neither originate transactions from A nor authorize a new permit as A through plain `ecrecover`. Record how the fixture models these two independent assumptions. Round 1 does not test protocol enforcement of either restriction. Mark both as assumed and any claim of demonstrated protocol retirement as **UNVERIFIABLE**. Ordinary EIP-7702 delegation and cutoff C alone provide neither guarantee. See [EIP-8298](https://eips.ethereum.org/EIPS/eip-8298) and [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151) for protocol context. Existing allowances and the separate permit control at T remain in scope.

7. **Freeze the later claim state R.** Record the pre-claim state and keep K unchanged and valid for the baseline case. Bob still holds 100 tokens, `allowance(Bob, A) = 100` and `allowance(Bob, B) = 0`.

8. **Sign the call off-chain.** Alice signs the exact execution payload below with K. For this claim the target is the token, native value is zero and calldata encodes `transferFrom(Bob, B, 100)` in token units. Any relayer may submit the signed payload to A directly or forward it through B without changing it.
9. **Verify at A.** A checks the signature on-chain against its active local key commitment and enforces the signed fields, including the current binding ID, nonce and expiry. Record the state used at execution separately from the independent ERC-8373 finding at R. A public binding or a call from B alone grants no authority.
10. **Execute from A.** A consumes the binding-scoped nonce before the external call and performs the signed call as A. The token sees A as spender and transfers directly to B. Revert the operation, including nonce consumption, on a failed call. For this test token require a successful transfer result and verify the actual balance changes separately.

### General-purpose PQ execution at A

Use a permit-style authorization for one ordinary EVM `CALL`. This is a wallet message distinct from an ERC-2612 token permit. Publish the precise encoding and a signed example. The signature covers the operation type and version, chain ID, executing address A, active binding ID, target, native value, exact calldata, nonce and expiry. Use an unambiguous encoding. Neither the relay route nor the submitter confers authority. Forwarding through B needs no access to B's assets or administrative functions.

A checks its locally stored binding at execution. Authenticate each update against the current binding and apply updates in order.

For a [rotation under ERC-8373](https://github.com/ethereum/ERCs/blob/6c3989e32c3ece7ba84730363a2611f4c25c0f16/ERCS/erc-8373.md#L133), A must verify **both signatures over the same recomputed content address** of the new binding statement (`sha256(JCS(statement))`):

- The predecessor PQ key signs to authorize the transition (continuity).
- The new PQ key signs to prove possession.

If either signature is missing, cannot be verified, or fails verification, A must reject the rotation and preserve the current binding ID and key commitment. An accepted rotation replaces both when it takes effect.

Revocation requires the affected binding's PQ key signature and disables execution under that binding. Neither operation changes B's own key automatically.

Independent verifiers replay ERC-8373 off-chain and compare the governing binding with A's actual state. Document who relays updates, how delays are handled and what evidence establishes synchronization. A local check alone cannot establish that every anchored update reached A. Report any divergence explicitly, including changes between R and execution.

## What must hold at R and after settlement?

Report one verdict per claim, using fresh copies of R for the controls. Include the evidence for A's code transition, the signed claim, the receipt and pre- and post-claim state.

- For the baseline at R, the independently resolved binding and A's active ID and key commitment agree. Report the binding result, stored state and execution outcome separately.
- The authorized claim reduces Bob's balance and its allowance to A by 100, increases B's balance from 100 to 200 and leaves A's balance and Bob's allowance to B unchanged.
- Missing or revoked local authorization, a mismatched binding ID, or a missing PQ signature prevents execution. Missing off-chain evidence limits the independent verdict even if a call succeeds.
- A direct attempt by B to spend Bob's allowance fails. If Bob revokes the allowance before execution, a valid binding and claim cannot restore it.

## Signature scope

The account verifier may be a mock for the first run. Label the binding and account verifier separately as real or simulated. A mock can test key selection and authorization flow. Mark any cryptographic claim dependent on a mock as **UNVERIFIABLE**. Report real PQ verification costs only when measured.

## Proposed controls for the first round

### Second genesis (known-answer control)

Once A has a binding tip, submit a second genesis for A using the legacy key and a different PQ key. The claim “the second genesis supersedes the existing binding at T” should be **REFUTED**. Check B's unchanged authority separately. The expected result is public. Report independent reproduction of this control separately from blind findings.

### Does A enforce the claim nonce and binding? (known-answer control)

Start from R, the pre-claim snapshot. Complete steps 8–10 once with claim nonce `q`. From that **post-settlement** state, restore Bob's balance to 100 from a separate fixture account and have Bob approve A for 100 again. Preserve A's code and storage, including the consumed `q`, and B's balance of 200. Save this restored state.

Run each row on its own copy of the restored state. Keep the active binding, key K, original expiry and all other claim fields fixed except as shown. Use the same block timestamp before expiry and a fresh relayer transaction for each row. K signs each new claim. Both new claims use the same next unused nonce.

| Signed claim | Required result at A | Bob balance | `allowance(Bob, A)` | B balance |
| --- | --- | --- | --- | --- |
| Original claim, byte for byte | Reject consumed `q` | 100 | 100 | 200 |
| Active binding, next nonce | Consume the new nonce and settle once | 0 | 0 | 300 |
| Different binding identifier, next nonce | Reject the binding mismatch | 100 | 100 | 200 |

For the third row, replace the second row's `content_address` with a different, well-formed value and sign again with K. Keep the supplied binding evidence unchanged.

Record the signed bytes, receipts, nonce state before and after, and a trace or equivalent evidence of the decisive check at A. Each rejection must leave A's claim nonce state unchanged. A's token balance and `allowance(Bob, B)` remain zero in all three rows. An unexplained revert leaves the reason **UNVERIFIABLE**.

Report these public controls separately from blind findings. The first two rows implement [Federico's nonce proposal](https://github.com/trustless-ai/Trusty-Wallet/commit/13bc3c4121723504bc1704f1222020df32ca1c7a). The third tests [Echo's proposed binding check](https://github.com/trustless-ai/Trusty-Wallet/pull/1#issuecomment-7891376734) at a fixed binding. Rotation and revocation require separate evidence.

### Does the signed call survive a change in authority?

On separate copies of R, sign a valid call and then apply a PQ-authorized rotation or revocation at A before submission. The unused, unexpired old call must fail in both cases. Also test a changed destination in the calldata without re-signing. Record the decisive check and unchanged balances and nonce. If both relay routes are supported, a successful direct submission must prevent replay through B and vice versa.

### Which binding can authorize a call at execution?

For a signed call through A, use the [binding in force](https://github.com/ethereum/ERCs/blob/6c3989e32c3ece7ba84730363a2611f4c25c0f16/ERCS/erc-8373.md#L184-L190) at execution. If A cannot establish that its local state reflects that binding, it must reject the call before consuming a claim nonce or calling the target. Round 1 may anchor and install updates atomically if the declared anchor mechanism enforces this for every accepted update. Installing a future rotation schedules the switch.

**Scheduled rotation.** On a separate branch, anchor and install a valid K1 → K2 rotation before R. Choose an activation timestamp E (`activated_at`) with `R < E - 1` in Unix seconds. Prepare two calls for the same transfer, each signed by the corresponding key with its own binding ID and next unused nonce. Both calls must remain unexpired through E. Run each cell on a fresh copy of this branch's R snapshot.

| Execution time | K1 call | K2 call |
| --- | --- | --- |
| E − 1 second | Settle once | Reject |
| E | Reject | Settle once |

**Synchronization gap.** On separate branches, delay installation or make the freshness check unavailable. Submit an otherwise valid K1 call while A cannot establish the effective binding. It must fail. Restore synchronization without changing balances, allowances or claim nonces and retry the same signed bytes before expiry.

- If K1 remains in force, the retry settles once.
- If K2 has taken over, reject the retry and accept a fresh K2 call.
- If revocation has taken effect, reject the retry. Authority ends at the revocation anchor and never falls back to a predecessor.

Anchor before R wherever A must originate a transaction. Label any simulated gap. Record the anchor, installation and execution positions, the effective key or its absence, and the decisive check. For each refusal, verify unchanged balances, allowances and claim nonces. Check B's key separately. Missing evidence of freshness leaves the independent synchronization verdict **UNVERIFIABLE**.

### Which key did B install?

Include a checkpoint **P** in the evidence bundle after step 3 and before the first transfer to B. Provide a snapshot or enough data to replay that exact transaction boundary. At P, match the algorithm and public key from step 1 against B's active verifier code and configuration. If B stores a key commitment, specify how to recompute it.

Read B's configuration again at T. If A's binding rotates from K1 to K2 between P and T and B authorizes no change, B should still use K1. If the evidence at P is inconclusive, report **UNVERIFIABLE** for the installation claim. Assess current control at T separately.

### When does an outstanding permit expire?

For this control only, have A approve a separate test spender S for 20 tokens before migration. Run the control on isolated copies of T, independently of the later claim from Bob. Report the exposure if A is funded again. Use a fee-free [ERC-2612](https://eips.ethereum.org/EIPS/eip-2612#specification) token. At T, S has an allowance of 20 from A and zero from B. Use one valid, unsubmitted permit from A granting S 7 tokens, with nonce `n = nonces(A)` and a deadline D later than T's block timestamp.

Use the same signed permit on two fresh local copies of T with controlled block timestamps in Unix seconds. Submit it once per copy and compare the resulting states at D+1 with no other token activity.

| First submission | Call result | allowance(A, S) at D+1 | nonces(A) at D+1 | allowance(B, S) at D+1 |
| --- | --- | --- | --- | --- |
| At D | Succeeds and emits `Approval(A, S, 7)` | 7 | n+1 | 0 |
| At D+1 | Reverts | 20 | n | 0 |

The deadline limits when the permit can be used. An allowance already granted at D persists at D+1. Evaluate executability at T using T's own timestamp and state. Without independent evidence, report the signing time as **UNVERIFIABLE**.

### Can S spend when A receives tokens again? (known-answer control)

An empty A can hide a live allowance. Run this public control separately from the blind findings and Bob's claim. Start from **each** D+1 state above, after recording the permit result. Check that A holds 0, B holds 100 and `allowance(B, S) = 0`. Use a fresh recipient X and a separate funded fixture account, both distinct from A, B, Bob and S.

Run each row on a fresh copy. For the revoked row, have A call `approve(S, 0)` and confirm the allowance is zero **before** funding. For each funded row, transfer 1 token from the fixture account to A and verify that funding leaves both allowances unchanged. Issue no new spending grant. Have S call `transferFrom(source, X, 1)` in token units.

| State before the call | Source | Expected result | A balance after | X gain | A's allowance to S after (permit at D / first submitted at D+1) |
| --- | --- | --- | --- | --- | --- |
| Empty A | A | Reject | 0 | 0 | 7 / 20 |
| Funded A | A | Transfer | 0 | 1 | 6 / 19 |
| Revoked, then funded A | A | Reject | 1 | 0 | 0 / 0 |
| Funded A, attempt against B | B | Reject | 1 | 0 | 7 / 20 |

Record setup and call receipts, return data or revert, token logs and pre/post balances, allowances and `nonces(A)`. B must retain 100 with zero allowance to S. The permit nonce must stay at its D+1 value. On rejection (revert or `false`), require unchanged token state. Confirm success by the transfer and balance changes. An unexplained failure leaves its cause **UNVERIFIABLE**.

Report S's ability to spend from A separately from access to B. Compare each finding with the declared permission policy. The revocation row tests this allowance after D, when the fixture permit has expired. It makes no claim about other outstanding permits or retirement of A's key.

## Open questions for reviewers

- What evidence of synchronization should other implementations supply if anchoring and installation are separate transactions?

- Do the round 1 rules above provide enough evidence to reproduce A → K and K → B? Which exact cutoff timestamp and commitment encoding should we freeze?
  - For the later claim, apply the same as-of rules at R and report the result separately from T.
  - *Proposed (babyblueviper1):* pin ERC-8373 at ethereum/ERCs `6c3989e3` (#2361 merged), profile `pq_key_binding.v2`, decided **as of T**: only bindings and revocations anchored at or before T count (`cutoff_enforce.as_of()` in `assets/erc-8373`). Anchor evidence = the anchoring transaction's position `(chainId, blockNumber, transactionIndex, logIndex)` plus its receipt. Signatures per `check_signatures.mjs`: FIPS 204/205 pure mode, empty context, message recomputed from the statement, key resolved from the authenticated bindings, never taken from the envelope. A verifier reproduces A to K from the binding chain with those two checkers; K to B's installed verifier is not something 8373 says, so it needs B's code or bytecode at T plus a K-signed test operation (the "Does K work?" row).
  - *Addition (Echo-Merlini, for the ERC-8373 authors):* at this revision the `algorithm` field admits ML-DSA-44/65/87 and the twelve SLH-DSA parameter sets, but the conformance vectors cover ML-DSA-65 and SLH-DSA-SHA2-192s only, so round-1 builds should use one of those two. leanSPHINCS needs ethereum/ERCs#2379 and a later pin. For checkpoint P, the ERC's *Relation to EIP-8298* already states the check: if the migration records a commitment to the PQ key, a verifier compares it with the genesis binding's `pq_pubkey`.
- Which recovery classes can ERC-8373 cover, and which checks require separate wallet evidence?
  - *Proposed (babyblueviper1):* 8373 decides which key a verifier accepts for signed statements at T, including rotation, revocation and terminal (retired) records; since #2361 a stolen classical key alone cannot retire an identity. It says nothing about account-level recovery: guardians, modules, 7702 re-delegation or upgrade paths in B are wallet evidence, checked against B's code at T.
  - *Addition (Echo-Merlini, for the ERC-8373 authors):* in this POC A is a plain EOA, so the binding's subject names no registry and terminal records do not apply: its terminal history is empty by construction (*Where terminal records are anchored*). What limits the legacy key here is rotation and revocation. A rotation is signed by both the predecessor and new PQ keys, and a revocation by the revoked binding's PQ key (*Signature verification*, role table), so the ECDSA key alone can neither rotate nor revoke A's binding. A second genesis for A, anchored with the legacy key and a different PQ key, is refused once A has a tip (*Succession of ownership*; *Successor admission*, step 3, the chain rule applied at admission). Suggested attacker control: that second genesis, expected REFUTED by an 8373 verifier at T, with B's authority unchanged.
- Should all teams run the outgoing permit control alongside the incoming allowance scenario, or keep it as a follow-up?
  - *Proposed (babyblueviper1):* include one outstanding ERC-2612 permit in the shared fixture, not a follow-up case. It is the cleanest shared instance of the rule this draft already states ("Record whether a permit is executable at T separately from when it was signed. Signing time can be unknown") and it is exactly the (2)/(3) boundary from today's damon thread (Merlini): a permit carries a nonce and deadline but no authenticated signing timestamp, so an unanchored permit's signing time is UNVERIFIABLE by construction, the same non-retroactivity posture `as_of()` already applies to bindings in `assets/erc-8373`. Report executability-at-T and signing-time-UNVERIFIABLE as two separate rows per the table above, never collapsed into one verdict. Pavlo's boundary case (block timestamp == deadline, still valid) attaches as a sub-case on the same fixture rather than a second one. Whether S's policy table (keep/revoke/require fresh authorization) invalidates the permit by deadline or nonce is a wallet-policy choice the fixture records, not something the observation needs to assume.
