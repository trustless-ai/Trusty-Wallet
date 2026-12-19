# Trusty Wallet

![Trusty beside an asset safety pod on a red planet](assets/trusty-wallet.png)

Trusty Wallet is an asset safety pod for the post-quantum era. We’re exploring how people can move existing assets to a post-quantum account and understand exactly what they’re authorizing each time they sign.

We’re still brainstorming. The proposed design has three layers.

## Three layers

1. **Post-quantum accounts.** An account abstraction (AA) wallet with native post-quantum signature support and a migration path for assets held in existing ECDSA accounts.
2. **Verification tools and ERC standards.** The tooling layer brings together Trustless AI’s recomputation tools, safety evaluation suites, and ERC standards. These tools check what a transaction will do, what permissions it will leave behind, and give others the inputs to repeat those checks independently.
3. **Trusty, the safety agent.** Before the user signs, Trusty explains what the transaction authorizes, flags risks, and compares the request with the user’s intent. The user decides whether to sign and submit the transaction.

## Contributing

Questions, rough ideas, and feedback on all three layers are welcome. [Open an issue](https://github.com/trustless-ai/Trusty-Wallet/issues) to propose a use case or share a test case, or [join the Telegram group](https://t.me/+rKbR1EQcT8QxNzI0) to brainstorm with us. Pull requests are welcome too. See the [Trustless AI contribution guide](https://github.com/trustless-ai/.github/blob/main/CONTRIBUTING.md).
