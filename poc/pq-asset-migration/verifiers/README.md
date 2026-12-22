# Independent verification

Choose one [spec](../spec.md) claim or several. You can review an implementation while its PR is open, reproduce a merged build, or check a pinned testnet deployment.

For an open PR, start from a clean checkout of this repository. Replace `123` with the implementation PR number.

```sh
pr=123
git fetch https://github.com/trustless-ai/Trusty-Wallet.git "refs/pull/$pr/head"
git switch --detach FETCH_HEAD
git rev-parse HEAD
```

Follow the builder's README to deploy an isolated copy or locate the deployment. Capture the exact commit before testing. Run your own check against the same starting state. For example, compare the token balances and allowances before and after the claim with the transfer receipt.

For public tests, comment on the implementation PR or submit reusable code under `verifiers/<team-or-check>/` in a separate PR. Include a README with the tested commit or deployment, prerequisites, commands, evidence references and a verdict for each claim. Link the two PRs so others can rerun your work.

For a blind case, follow the [round protocol](../README.md#first-round). Keep findings, nonces and any code that reveals the answer private until reveal. Anyone who prepared a case sits out its blind evaluation.
