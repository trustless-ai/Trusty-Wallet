# POC · PQ Asset Migration Pod

Alice migrates 100 tokens from A into her PQ-protected Pod B. Months later she remembers that Bob had also approved A to spend 100 of his tokens. A can no longer originate ECDSA transactions. Can Alice still collect those tokens into B?

This is the shared scenario for our [Pod specification](spec.md). Teams independently implement the full flow, from ERC-8373 binding and EIP-7702 delegation through the factory deployment of B to the later claim. Alice signs a [general-purpose call](spec.md#general-purpose-pq-execution-at-a) off-chain. Anyone can relay it directly to A or through B. A checks its stored binding and the fresh PQ signature, then calls the token to transfer Bob's tokens into B.

The shared timeline is **P < T < C < R**. At P, check the binding and installed key. At T, verify the migration and remaining permissions. C is the shared ERC-8373 cutoff. At R, verify the binding and A's authority before the claim. Check the transfer separately after settlement. Independently replay the binding history and compare it with A's stored state. At R, restrictions on legacy transaction origination and plain `ecrecover` permits for A are explicit assumptions outside round 1 verification. Label simulated transitions and mock verifiers.

## Start building or testing

Public implementation work and independent checks can start now. The formal blind round begins once the shared rules and configuration are frozen.

- **Build a Pod.** Choose [impl-01](implementations/impl-01/README.md), [impl-02](implementations/impl-02/README.md) or your own directory under [implementations](implementations/README.md). Open a PR with your contracts, deployment instructions and tests.
- **Verify a Pod.** Follow the [independent testing guide](verifiers/README.md) to test a PR directly, rerun a merged implementation or inspect a testnet deployment. Share public feedback on the builder's PR or contribute a standalone verifier.

## Blind exercise roles

**Pod builders** prepare a reproducible case using smart contracts, deployment scripts and a real or mock signature verifier. Two independently built cases are enough to start. Each builder records the expected findings privately, including any intentional deviations from the spec.

**Independent verifiers** inspect both cases using their own tools. A verifier can focus on one question, such as key binding, recovery or token allowances. Anyone who prepared a case sits out its blind evaluation.

## First round

1. **Agree on the rules.** Review the [draft](spec.md) together. Follow the [round 1 verification rules](spec.md#round-1-verification-rules). Freeze the exact cutoff timestamp, finality rule, spec commit, the asset inventory, permission policy, questions and evidence requirements before building cases.
2. **Commit the answer keys.** Each builder privately saves expected results with a fresh random nonce. Publish the SHA-256 digest of the exact file bytes before distributing the case. Keep the file and nonce private until reveal.
3. **Share the cases.** Give each verifier the same evidence for each case, without labels that reveal expected outcomes. Include a case ID, chain and snapshot references, deployment addresses, code or bytecode, starting and final state, transactions, binding evidence, verifier mode and replay instructions. Include the [wallet and factory events](spec.md#round-1-events-and-checkpoints) and the separate post-settlement receipts. Pin the evidence bundle by digest. A private product codebase is unnecessary if the test case can be checked independently.
4. **Commit independent findings.** Each verifier records the case ID, evidence digest, checkpoints P, T and R as applicable, checks, verdicts, supporting observations, tool versions and reproduction steps. Add a fresh private nonce and publish only the SHA-256 digest of the exact findings file. OpenTimestamps can provide an additional timestamp. Wait for every participating verifier to commit before revealing any answers.
5. **Reveal and rerun.** Publish the original files including their nonces, check the digests, then compare and reproduce findings per claim. Record disagreements, missing evidence and ambiguous requirements as feedback on the spec.

## Reporting results

Report the [second genesis control](spec.md#second-genesis-known-answer-control), the [nonce and binding control](spec.md#does-a-enforce-the-claim-nonce-and-binding-known-answer-control) and the [re-funding control](spec.md#can-s-spend-when-a-receives-tokens-again-known-answer-control) separately from blind findings. All three have public expected results and count as independent reproduction only. Keep the answer keys for blind cases private until reveal.

Use one verdict per claim. **VERIFIED** means the evidence establishes the claim within the stated scope. **REFUTED** means there is a reproducible counterexample. **UNVERIFIABLE** means the available evidence cannot settle it.

For example, a verifier might establish that the old key cannot sign a direct payment from B while lacking enough evidence to assess recovery. Keep both findings visible. A committed answer key records the builder's expectations. Independent evidence can expose a mistake in those expectations too.

To join the blind round, identify the case you will build or the claims you can independently verify in your PR or a linked issue.
