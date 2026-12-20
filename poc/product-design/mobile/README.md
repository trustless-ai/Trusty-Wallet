# Trusty mobile prototype

Open `index.html` in a browser after cloning the repository or extracting the branch ZIP. No build or wallet connection is required. Use a phone-sized window for the intended layout.

![Welcome, the AA Pod scene and My Planet](screens/preview.png)

Choose **Explore** to open My Planet. Tap a chamber to visit it, then tap the chamber again to open its controls. The [left drawer](screens/drawer.png) opens each preset directly. Tap Trusty for help or [hold for tools](screens/commands.png).

## Four AA Pods

![Pocket, Trading, PQ and Privacy Pod controls](screens/pods-preview.png)

| Open locally | Try it |
| --- | --- |
| `index.html#pocket` | Choose a contact, review a sample payment and toggle Trusty spend alerts. |
| `index.html#trading` | [Inspect a candle](screens/trading-detail.png) and compare three simulated strategy returns. Pause an agent or change the grid settings. Backtesting is a placeholder. |
| `index.html#pq` | Inspect the signing policy, review a token approval and preview migration. |
| `index.html#privacy` | Hide the displayed balance or preview a fresh receiving address. |

## Trusty signature check

Open `index.html#signing` or tap Trusty and choose **Signature check**. The example shows a reward claim disguising an EIP-7702 delegation. Tap the authorization to see which fields are signed. The forwarding behavior belongs to the fictional delegate in this scenario. Reject the request to return.

<img src="screens/signing.png" alt="Trusty blocks a simulated phishing request" width="320">

All balances, market data, bot results and security findings are illustrative. The demo runs locally in memory. It never signs, trades, scans contracts or moves real assets. Reload to reset.
