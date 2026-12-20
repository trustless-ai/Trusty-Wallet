# Product design · Your first AA Pod [![What is an AA Pod?](help.svg)](#what-is-an-aa-pod)

**Interaction concept · Open for feedback**

![Trusty and a glass safety chamber on a red planet](../../assets/trusty-wallet.png)

Imagine landing on a quiet planet. Trusty waves. You tap the little robot, choose what you want to protect, and watch your first AA Pod take shape. You can get started without connecting an existing wallet.

This walkthrough explores the experience on a phone, desktop, or browser extension. The screens are wireframes. The [migration experiment in PR #1](https://github.com/trustless-ai/Trusty-Wallet/pull/1) defines the technical checks for moving assets and exercising a forgotten allowance later.

## Try the mobile prototype

[See the interactive prototype and screenshots](mobile/README.md). Open `mobile/index.html` locally to explore four AA Pods and a simulated signature check.

## What is an AA Pod?

> An AA Pod is a customizable smart contract account built with account abstraction (AA). It has its own address, assets, and rules. You choose which features, called Units, to add.

Use **AA Pod** from the first welcome screen onward. Place a small circled question mark just above the end of the label, shown as `(?)` in the wireframes. Tapping it opens the explanation above in a popover or mobile bottom sheet. Closing it returns to the same step with all choices intact. Give the icon a larger tap target, keyboard access, and the accessible name “What is an AA Pod?”

## 1 · Meet Trusty

The planet fills the screen. Trusty is the first thing you can interact with. Tap Trusty or use the primary button to start the same guided conversation. Returning users can restore an existing AA Pod.

```text
┌─────────────────────────────────────────┐
│        ✦                        ◯       │
│                         ✧               │
│              Hi, I'm Trusty.            │
│     Let's build your first AA Pod (?)   │
│                                         │
│                 [Trusty]                │
│              Desert landing site        │
│                                         │
│           [ Create an AA Pod ]          │
│           Restore an AA Pod             │
└─────────────────────────────────────────┘
```

## 2 · Choose a starting point

Trusty asks, “What would you like to do?” Each choice starts from a blueprint, a set of suggested Units the user can customize.

| Blueprint | What the user wants to do |
| --- | --- |
| **Asset Safety AA Pod** | Protect my assets with a post-quantum (PQ) key. |
| **Agent AA Pod** | Give an agent a small, isolated budget and explicit limits. |
| **Custom AA Pod** | Choose my own Units from scratch. |

The first walkthrough follows **Asset Safety AA Pod**. The other two are future design directions. Migration is an optional action available after account setup.

## 3 · Choose Units and prepare the account

```text
┌─────────────────────────────────────────┐
│ ‹          Build your AA Pod (?)        │
│                                         │
│               ╭─────────╮               │
│              ╱     ◇     ╲              │
│              ╰───────────╯              │
│ Name   [ My Savings                   ] │
│                                         │
│ Suggested Units                         │
│   PQ signature          ML-DSA       ›  │
│   Recovery              Set up       ›  │
│   Asset support         ERC-20       ›  │
│   Trusty assistant      Enabled      ›  │
│   + Add a Unit                          │
│                                         │
│           [ Create AA Pod ]             │
└─────────────────────────────────────────┘
```

Users can keep the defaults or inspect each Unit. Explain the permissions a Unit requests before enabling it. ML-DSA is illustrative. For the migration experiment, recovery must never give the old key independent control. A recovery option that adds another signing authority is outside this profile.

Generate the PQ key locally and guide the user through backup confirmation. Show the AA Pod taking shape on the planet. Light up its blue diamond only after verifying the deployed account and its key.

```mermaid
flowchart TD
    Start["Create AA Pod"] --> Key["Generate a PQ key locally"]
    Key --> Backup["Confirm the backup and initial Units"]
    Backup --> Address["Preview the CREATE2 address of B"]
    Address --> Choice{"What would you like to do?"}
    Choice --> Receive["Receive assets"]
    Choice --> Move["Migrate from another wallet"]
    Choice --> Explore["Explore Units"]
    Receive --> Deploy["Deploy B and verify its configuration"]
    Deploy --> Ready["Show the receiving address"]
    Move --> Connect["Connect the original wallet A"]
    Explore --> Preview["Preview compatible Units"]
```

**Address prepared** means the address is predictable. **Ready to receive** means the wallet has verified the deployed account. Keep the distinction visible. If deployment or verification fails, show the failed check and a retry action before inviting deposits.

The [CREATE2 address](https://eips.ethereum.org/EIPS/eip-1014) depends on the factory address, salt, and initialization code hash. The design proposes binding the PQ public key and initial configuration into those inputs and using an account index to distinguish multiple AA Pods. Refresh the preview if any address input changes. Once deployed, keep the existing address visible when editing Units.

## 4 · Bring assets from an existing wallet

> Your AA Pod address is ready. Would you like to bring assets over from another wallet?

Offer **Receive assets**, **Migrate from another wallet**, and **Maybe later**. The user can reopen migration from the AA Pod at any time.

For the first migration walkthrough, B is a prepared address. Deployment happens after the original wallet A has established the binding. An already deployed B would require a separate compatibility check before linking it to A.

On desktop, show a WalletConnect QR code. On the same phone, offer a wallet handoff. Confirm the network and source address, then check that the connected wallet supports the requested actions. If delegation is unsupported, explain which step is blocked and let the user resume with a compatible wallet.

```mermaid
sequenceDiagram
    actor User
    participant UI as Trusty Wallet
    participant A as External wallet A
    participant F as Factory
    participant B as AA Pod B
    User->>UI: Prepare PQ key K and preview address B
    User->>UI: Choose migration
    UI->>A: Connect via WalletConnect
    A-->>UI: Confirm address, network and capabilities
    UI->>User: Review the ERC-8373 binding to K
    User->>A: Sign and send the binding directly from A
    UI->>UI: Verify binding evidence and PQ proof of possession
    User->>A: Approve EIP-7702 delegation
    A->>F: Request deployment with K
    F->>B: Deploy and initialize B
    UI->>B: Check address, code and installed key
    UI->>User: Show assets, permissions and fees
    User->>A: Confirm transfer of selected assets
    A->>B: Transfer assets
    UI->>User: Report balances and remaining permissions
```

Trusty explains each request. The user signs in the appropriate wallet and keeps A's private key there. If the binding, predicted address, or installed key cannot be verified, pause before funding. Show separate results for assets moved, control of B, and permissions left at A. EIP-7702 alone leaves A's ECDSA authority active.

**Months later**, Alice remembers that Bob gave A a token allowance. In the experiment, A now retains claim-capable code with ECDSA transaction origination disabled. Show whether Bob's allowance still exists, who can use it, and where the tokens will go. Alice signs a fresh claim with K. A checks the earlier binding and the new authorization, then uses its allowance to transfer tokens directly from Bob to B. If Bob revoked the allowance, explain why the transfer cannot proceed.

## 5 · Return to the planet

Tap the circular control at the top left to open the AA Pod switcher. Each row opens a separate workspace. Selecting a chamber on the planet opens the same view. On small screens the drawer overlays the workspace.

```text
┌──────────────────────┬──────────────────────────────────┐
│ ◉  My AA Pods (?)    │  My Savings       Ready          │
│                      │                                  │
│ + New AA Pod         │             $12,580              │
│                      │           ╭─────────╮            │
│ ◆ My Savings         │          ╱     ◇     ╲           │
│ ◇ Trading            │          ╰───────────╯            │
│ ◇ Research           │                                  │
│                      │     Send    Receive    Migrate   │
│ ──────────────────── │                                  │
│ Explore Units        │     Installed Units           ›  │
│ Settings             │     [ Ask Trusty…             ]  │
└──────────────────────┴──────────────────────────────────┘
```

Trusty can explain migration history in My Savings, summarize a strategy in Trading, or run a verification tool in Research. Each workspace has its own context and permissions. Switching accounts clears pending action previews. Cross-account access requires explicit permission.

## Interaction principles

Use the planet for exploration, conversation for guidance, and a dedicated review screen for actions involving funds or permissions. Always show the active AA Pod, network, recipient, amount, fees, and lasting permissions before confirmation. Offer the same actions through visible controls for people who prefer to skip the conversation or animations.

As users add AA Pods, new chambers appear on the planet. Installed Units can change their appearance. Keep balances and account status readable without relying on the artwork.

## Questions for the first walkthrough

- Can a first-time user explain what an AA Pod is after opening the help bubble?
- Can they tell when B is ready to receive assets and which wallet signs each step?
- Can they leave migration, come back later, and find the right AA Pod without starting over?
