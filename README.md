# Trusty Wallet

![Trusty beside an asset safety pod on a red planet](assets/trusty-wallet.png)

Trusty Wallet is an asset safety pod for the post-quantum era.

Beyond a single wallet, Trusty is an open, decentralized, multi-chain **wallet harness** where anyone can build, customize, and connect their own asset safety pods.

Trusty Wallet is designed for mobile devices (Android and iOS), desktops (macOS, Windows, and Linux), and browser extensions for Chrome and other browsers.

Each Pod can have its own assets, permissions, security policies, and AI agents. Developers can create new functional units, and users can freely combine them to build their own wallet experience.

🚀 **We're currently in the early brainstorming stage.** Ideas, experiments, and contributions are welcome. Nothing is set in stone yet.

## Architecture

Trusty Wallet is built around four core concepts.

```text
                    Trusty Wallet Harness

    ┌────────────────┐ ┌────────────────┐ ┌────────────────┐
    │   Safety Pod   │ │   Safety Pod   │ │   Safety Pod   │
    │                │ │                │ │                │
    │  PQ Unit       │ │  Agent Unit    │ │  ERC Unit      │
    │  Recovery Unit │ │  Trading Unit  │ │  Security Unit │
    │  Security Unit │ │  Price Unit    │ │  Recompute Unit│
    │                │ │                │ │                │
    │   AA Account   │ │   AA Account   │ │   AA Account   │
    └───────┬────────┘ └───────┬────────┘ └───────┬────────┘
            │                  │                  │
    ════════╧══════════════════╧══════════════════╧════════
                    Multi-chain AA Bus
```

- **Harness** — The open framework that brings everything together, providing a shared foundation for building programmable wallets.
- **Bus** — The multi-chain account abstraction (AA) infrastructure connecting Pods and enabling asset transfers and interactions between them.
- **Pod** — An independent asset safety pod backed by its own AA account, with its own assets, permissions, and security policies.
- **Unit** — A composable functional component that anyone can develop, install, and combine within a Pod. A Unit can provide a signature algorithm, support an asset standard such as ERC-20, ERC-721, ERC-1155, or ERC-8378, implement a security check, run a verification tool, or introduce an AI agent.

One Pod might protect long-term holdings with post-quantum signatures and independent recovery mechanisms. Another might give an AI agent a small, isolated budget to experiment with automated trading. A third might serve as a workspace for security research and verification.

**Developers build Units. Users compose Pods. Pods interact through the Bus.**

## Three Layers of a Pod

Each Pod is composed of Units organized into three functional layers. Users can customize each layer by adding, removing, or replacing compatible Units to suit their needs.

```text
    ┌─────────────────────────────────────────────┐
    │                 Safety Pod                  │
    │                                             │
    │  ┌───────────────────────────────────────┐  │
    │  │  Agent Layer                          │  │
    │  │  Trusty · Trading Agent · Watchers    │  │
    │  └───────────────────────────────────────┘  │
    │  ┌───────────────────────────────────────┐  │
    │  │  Tooling Layer                        │  │
    │  │  Security · Recompute · ERC Tools     │  │
    │  └───────────────────────────────────────┘  │
    │  ┌───────────────────────────────────────┐  │
    │  │  Base Layer                           │  │
    │  │  PQ Signers · Assets · Permissions    │  │
    │  └───────────────────────────────────────┘  │
    │                                             │
    │                 AA Account                  │
    └──────────────────────┬──────────────────────┘
                           │
    ═══════════════════════╧═══════════════════════
                  Multi-chain AA Bus
```

### 🔑 Base Layer — Accounts & Assets

The foundation of each Pod, supporting post-quantum signatures, migration of existing ECDSA assets, asset standards, and programmable account permissions.

**Example Units**

- Post-quantum signature schemes such as ML-DSA, SLH-DSA, leanSPHINCS, E-SHRINCS, and Chained WOTS ([ERC-8553](https://github.com/ethereum/ERCs/pull/2347)).
- Post-quantum smart accounts ([ERC-8801](https://github.com/ethereum/ERCs/pull/2308)) and dual-key asset vaults.
- Legacy asset migration, post-quantum key binding ([ERC-8373](https://eips.ethereum.org/EIPS/eip-8373)), and signing authority retirement.
- Asset standards such as ERC-20, ERC-721, ERC-1155, and ERC-8378.
- Recovery, multisig, session keys, and spending policies.

### 🧰 Tooling Layer — Security & Verification

A collection of recomputation utilities, safety evaluation suites, and ERC-based tools that help users inspect transactions, evaluate risks, and independently verify results.

**Example Units**

- Transaction decoding and simulation.
- Token approval and permission analysis.
- Post-quantum account inspection, migration verification, and permission auditing.
- Security evaluation and risk detection.
- [Recompute Kit](https://github.com/trustless-ai/recompute-kit) integrations.
- Recomputable Verification Receipts (ERC-8404).
- [Trustless AI ERC integrations](https://github.com/trustless-ai/agent-ercs).

### 🤖 Agent Layer — AI Assistance & Automation

AI agents and automation that use the capabilities of the underlying layers to assist users and perform authorized tasks.

**Example Units**

- Trusty, the AI-powered transaction safety assistant.
- Price alerts and market intelligence.
- Onchain event monitoring and notifications.
- Automated trading and portfolio management agents.
- Custom agent skills and workflows.

Trusty itself never submits transactions on behalf of users. Users can also equip individual Pods with autonomous agents that operate within explicitly authorized permissions and spending limits.

## Contributing

There are many ways to get involved. You can build a Unit, propose an ERC integration, contribute a security test suite, develop a new agent, design a custom interface, or simply share an idea.

- 💬 [Join our Telegram group](https://t.me/+rKbR1EQcT8QxNzI0) to brainstorm and meet other contributors.
- 💡 [Open an issue](https://github.com/trustless-ai/Trusty-Wallet/issues) to propose ideas, use cases, or improvements.
- 🛠️ Submit a pull request to contribute implementations, experiments, tests, or documentation.

See the [Trustless AI contribution guide](https://github.com/trustless-ai/.github/blob/main/CONTRIBUTING.md).
