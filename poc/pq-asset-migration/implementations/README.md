# Independent Pod implementations

Pick an unclaimed directory or create one named after your team. Check [open PRs](https://github.com/trustless-ai/Trusty-Wallet/pulls) first. A draft PR is enough to let others know where you are working.

- [impl-01](impl-01/README.md)
- [impl-02](impl-02/README.md)

Start from the [migration spec](../spec.md). Keep the project self-contained so another team can build it from a clean checkout. Choose your own framework and use its native directory names. For example, a project might use this layout.

```text
implementations/<team>/
├── README.md
├── contracts/       # Account, factory and supporting contracts
├── scripts/         # Deploy, initialize and export the fixture
├── tests/           # Public scenarios and controls
└── ...              # Toolchain configuration and dependency pins
```

For a new directory, run these commands from the repository root, replacing `my-team` with your chosen name.

```sh
cd poc/pq-asset-migration/implementations
mkdir my-team
cp _template/README.md my-team/README.md
cd my-team
```

## Ready for independent testing

Include contract source, executable tests, a deployment procedure and a README with exact commands. A reviewer should be able to deploy on a fresh local chain or reproduce the documented testnet run without access to your machine. Give the reviewer a way to obtain A, B, the token and anchor addresses, plus the evidence for each supported checkpoint.

Open a PR against `main` and link directly to your README. Say which steps work, what is simulated and which checks you would like others to run. Keep public control results in the PR. Follow the [commit-before-reveal rules](../README.md#first-round) for blind cases.
