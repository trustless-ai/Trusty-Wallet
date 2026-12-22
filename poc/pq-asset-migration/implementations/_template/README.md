# <Implementation name>

Replace the prompts below with instructions another contributor can run from this directory.

## Scope

- Maintainer, [spec](../../spec.md) commit and supported steps.
- Account design, signature scheme and verification mode. Identify mocks, protocol assumptions and incomplete checks.
- Network, chain ID, EVM fork, tool versions and dependency pins.

## Build and deploy

1. Give the exact install and build commands and list required environment variables. Use example values and keep private keys out of the repository.
2. Explain how to start or reset a compatible local node, or connect to the selected testnet. Describe how to provision test accounts and tokens.
3. Give the deployment and initialization commands. Show how to retrieve addresses, ABIs, transaction hashes and the starting balances and allowances.
4. For a shared deployment, provide its chain ID, deployment block, contract addresses and source commit. Explain how to reproduce destructive tests on an isolated copy.

## Run and verify

- Give commands for the migration, the later claim and the public tests. Include expected results and how to reset between cases.
- For the baseline, show A holding 0 and B holding 100 at T. At R, Bob still holds 100. After settlement B holds 200 and Bob's allowance to A is zero.
- Show how to export and replay the [checkpoint evidence](../../spec.md#evidence-for-independent-verification) for P, T and R, plus the settlement receipt. Include the configuration, snapshot references, event logs, signed payloads and evidence digest.
- State what an independent verifier can check and how to reproduce any known limitations.
