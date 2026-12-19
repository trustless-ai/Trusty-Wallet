# POC · PQ Asset Migration Pod

We want to test one [Pod specification](spec.md) through independent implementations and a blind verification exercise. Can different teams agree on what moved, who still has control, and which permissions survived?

The first scenario follows a legacy EOA through ERC-8373 key binding and EIP-7702 delegation into a newly created child Pod. Each team can choose its own implementation. Same-address recovery could be a useful comparison in a later exercise because its balance and allowance checks differ.

## How to participate

**Pod builders** prepare a reproducible case using smart contracts, deployment scripts and a real or mock signature verifier. Two independently built cases are enough to start. Each builder records the expected findings privately, including any intentional deviations from the spec.

**Independent verifiers** inspect both cases using their own tools. A verifier can focus on one question, such as key binding, recovery or token allowances. Anyone who prepared a case sits out its blind evaluation.

## First round

1. **Agree on the rules.** Review the [draft](spec.md) together. Freeze its commit, the asset inventory, permission policy, questions and evidence requirements before building cases.
2. **Commit the answer keys.** Each builder privately saves expected results with a fresh random nonce. Publish the SHA-256 digest of the exact file bytes before distributing the case. Keep the file and nonce private until reveal.
3. **Share the cases.** Give each verifier the same evidence for each case, without labels that reveal expected outcomes. Include a case ID, chain and snapshot references, deployment addresses, code or bytecode, starting and final state, transactions, binding evidence, verifier mode and replay instructions. Pin the evidence bundle by digest. A private product codebase is unnecessary if the test case can be checked independently.
4. **Commit independent findings.** Each verifier records the case ID, evidence digest, block T, checks, verdicts, supporting observations, tool versions and reproduction steps. Add a fresh private nonce and publish only the SHA-256 digest of the exact findings file. OpenTimestamps can provide an additional timestamp. Wait for every participating verifier to commit before revealing any answers.
5. **Reveal and rerun.** Publish the original files including their nonces, check the digests, then compare and reproduce findings per claim. Record disagreements, missing evidence and ambiguous requirements as feedback on the spec.

## Reporting results

Use one verdict per claim. **VERIFIED** means the evidence establishes the claim within the stated scope. **REFUTED** means there is a reproducible counterexample. **UNVERIFIABLE** means the available evidence cannot settle it.

For example, a verifier might establish that the old key cannot sign a direct payment from B while lacking enough evidence to assess recovery. Keep both findings visible. A committed answer key records the builder's expectations. Independent evidence can expose a mistake in those expectations too.

To join, comment on the draft with the case you would like to build, the check you can independently run, or a rule you think needs clarification.
