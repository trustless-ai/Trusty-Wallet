// Local interaction samples. No keys, transactions, or external services.
const demo = {
  amount: "",
  contact: 0,
  alerts: true,
  bot: 0,
  period: 1,
  grid: 0,
  hidden: true,
  receipt: 1,
  revoked: false,
};
const contacts = ["Luna", "Kai", "Nova"];
const grids = [
  [3120, 3360, 6],
  [3180, 3300, 6],
  [3000, 3500, 10],
];
const deckButton = (id, text, cls = "") =>
  `<button class="${cls}" data-go="deck-${id}">${text}</button>`;
const deckIcon = (name) => {
  const paths = {
    lock: '<rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 018 0v3m-4 4v3"/>',
    eye: '<path d="M2 12Q12 -3 22 12Q12 27 2 12Z"/><circle cx="12" cy="12" r="3"/>',
    erase: '<path d="M9 5h12v14H9l-7-7zM12 9l6 6m0-6-6 6"/>',
    shield: '<path d="M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8 12l3 3 5-6"/>',
    pause: '<path d="M8 5v14m8-14v14" stroke-width="4"/>',
    play: '<path d="M6 4l14 8-14 8z"/>',
  };
  return `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name]}</svg>`;
};
function cockpit() {
  const a = accounts[active];
  return `<div class="deck ${a.color}">
 <div class="deckHead">${round("home", "arrow-left", "Back to scene")}<button data-go="switch"><img src="assets/pod-${a.color}.png" alt="">${a.name}${icon("chevron-down")}</button>${round("planet", "orbit", "My planet")}</div>
 <div class="deckBody">${[pocketDeck, tradingDeck, pqDeck, privacyDeck][active]()}</div>
 <div class="deckFoot">Ethereum demo · No live transactions</div></div>`;
}
const unitLine = (
  key,
  title,
  detail,
  leading = icon("layers-3"),
  end = icon("chevron-right"),
) =>
  `<button class="unitLine" data-go="${key}">${leading}<span>${title}<small>${detail}</small></span>${end}</button>`;
const trustyFace = '<img class="tinyTrusty" alt="" src="assets/robot.png">';
function pocketDeck() {
  return `<div class="payTop"><h2>Quick pay</h2>
 ${deckButton("contact", `<b class="avatar">${contacts[demo.contact][0]}</b> To ${contacts[demo.contact]} ${icon("chevron-down")}`, "recipient")}</div>
 <div class="sum"><strong id="payAmount" style="--digits:${demo.amount.length || 5}">${demo.amount || "0.00"}</strong> USDC<small>${decimals(accounts[0].usdc)} USDC available</small></div>
 <div class="digits">${[1, 2, 3, 4, 5, 6, 7, 8, 9, ".", 0, "del"].map((k) => deckButton("key" + k, k === "del" ? deckIcon("erase") + '<span class="sr">Delete digit</span>' : k)).join("")}</div>
 ${deckButton("review", "Review payment " + icon("arrow-right"), "deckCTA")}
 <div class="moduleLines">${unitLine("wots", "Chained WOTS", "One-time key for each payment", deckIcon("shield"))}
 ${unitLine("deck-alert", "Trusty spend alerts", "Notify me after each payment", trustyFace, `<i class="toggle ${demo.alerts ? "on" : ""}" aria-label="${demo.alerts ? "On" : "Off"}"></i>`)}</div>`;
}
// Fictional cumulative returns, all rebased to zero for each display window.
const bots = [
  {
    name: "DeepSeek",
    rule: "Grid trading",
    color: "#62edcf",
    running: true,
    returns: [
      [
        0, 0.08, 0.03, 0.16, 0.1, 0.18, 0.2, 0.12, 0.1, 0.14, 0.19, 0.25, 0.21,
        0.32, 0.29, 0.39, 0.35, 0.33, 0.43, 0.47, 0.35, 0.41, 0.39, 0.45, 0.52,
      ],
      [
        0, 0.3, 0.16, 0.6, 0.53, 1.1, 0.9, 1.4, 1.3, 1.74, 1.23, 1.4, 1.01,
        1.38, 1.66, 2.3, 2.14, 2.6, 2.33, 2.9, 2.6, 3.2, 2.93, 3.14, 3.42,
      ],
      [
        0, 1.1, 0.4, -0.2, 0.9, 1.8, 1.5, 2.1, 1.7, 1.2, 1.9, 3.1, 2.6, 3.7,
        4.3, 3.5, 3.8, 3.3, 4.5, 5.1, 4.8, 5.5, 4.7, 5.2, 5.76,
      ],
    ],
  },
  {
    name: "Claude Code",
    rule: "Momentum",
    color: "#ffbd75",
    running: true,
    returns: [
      [
        0, -0.04, -0.13, -0.04, -0.08, 0.03, 0.09, 0.17, 0.22, 0.16, 0.26, 0.31,
        0.45, 0.37, 0.34, 0.31, 0.4, 0.28, 0.3, 0.22, 0.13, 0.19, 0.08, 0.11,
        0.2,
      ],
      [
        0, -0.14, 0.04, -0.26, 0.15, 0.12, 0.55, 0.35, 0.89, 1.03, 1.53, 1.97,
        2.26, 2.1, 2.45, 1.8, 1.6, 1.2, 1.47, 0.98, 1.22, 0.87, 1.17, 1.61,
        1.84,
      ],
      [
        0, 0.6, 1.4, 1.2, 2.4, 2, 2.6, 1.8, 2.3, 3.2, 3.8, 3.6, 4.7, 4.1, 4.8,
        5.3, 4.9, 5.7, 6.8, 5.9, 6.5, 6.2, 7.1, 6.8, 7.42,
      ],
    ],
  },
  {
    name: "ChatGPT",
    rule: "Mean reversion",
    color: "#c7a6ff",
    running: true,
    returns: [
      [
        0, 0.12, 0.15, 0.08, 0.21, 0.15, 0.05, -0.04, 0.02, -0.09, -0.05, 0.02,
        -0.11, -0.04, -0.09, -0.16, -0.22, -0.1, -0.04, 0.02, -0.04, -0.14,
        -0.09, -0.15, -0.12,
      ],
      [
        0, 0.14, 0.48, 0.35, 0.59, 0.3, -0.07, 0.08, -0.44, -0.26, -0.51, -0.15,
        0.32, 0.1, 0.74, 0.48, 0.68, 0.22, -0.13, 0.13, -0.35, -0.28, -0.82,
        -0.46, -0.64,
      ],
      [
        0, -0.5, 0.1, -0.25, -1, -0.8, -1.5, -0.6, -0.8, -0.15, 0.7, 0.28, 1.05,
        0.78, 0.4, 1.3, 1.9, 1.45, 1.7, 1.2, 2.1, 1.8, 2.6, 2.13, 2.84,
      ],
    ],
  },
];
// Local OHLCV fixtures. Both axes share the same opening-price baseline.
const windows = [
  {
    start: 3240,
    low: -0.4,
    step: 0.2,
    minutes: 60,
    count: 60,
    labels: ["−60m", "−45m", "−30m", "−15m", "Now"],
    prices: [
      3240, 3244, 3237, 3232, 3235, 3243, 3248, 3244, 3251, 3256, 3252, 3246,
      3241, 3247, 3243, 3250,
    ],
  },
  {
    start: 3200,
    low: -1,
    step: 1,
    minutes: 1440,
    count: 48,
    labels: ["−24h", "−18h", "−12h", "−6h", "Now"],
    prices: [
      3200, 3213, 3197, 3180, 3192, 3228, 3215, 3258, 3298, 3284, 3311, 3289,
      3262, 3277, 3232, 3246, 3220, 3258, 3279, 3241, 3250,
    ],
  },
  {
    start: 3080,
    low: -2,
    step: 2,
    minutes: 10080,
    count: 42,
    labels: ["−7d", "−5d", "−3d", "−1d", "Now"],
    prices: [
      3080, 3106, 3070, 3046, 3092, 3157, 3122, 3174, 3140, 3213, 3238, 3180,
      3160, 3218, 3263, 3304, 3260, 3232, 3250,
    ],
  },
];
function interpolate(values, t) {
  const p = t * (values.length - 1),
    i = Math.floor(p);
  return values[i] + ((values[i + 1] ?? values[i]) - values[i]) * (p - i);
}
function priceBars(w) {
  let open = w.start;
  return Array.from({ length: w.count }, (_, i) => {
    const t = (i + 1) / w.count,
      scale = (w.start * w.step) / 100;
    const close =
      i === w.count - 1
        ? w.prices.at(-1)
        : Math.round(
            interpolate(w.prices, t) + scale * 0.24 * Math.sin(2.36 * i),
          );
    const high =
      Math.max(open, close) +
      Math.ceil(scale * (0.09 + 0.2 * Math.abs(Math.sin(i * 3.7))));
    const low =
      Math.min(open, close) -
      Math.ceil(scale * (0.07 + 0.16 * Math.abs(Math.cos(i * 2.9))));
    const volume = Math.round(
      12 +
        (Math.abs(close - open) * 42) / scale +
        20 * Math.abs(Math.cos(i * 1.3)),
    );
    const bar = { open, high, low, close, volume };
    open = close;
    return bar;
  });
}
const barReadout = (b) =>
  ["open", "high", "low", "close"]
    .map((key) => `<span>${key[0].toUpperCase()} <b>${b[key]}</b></span>`)
    .join("");
function chart() {
  const w = windows[demo.period],
    bars = priceBars(w),
    left = 39,
    right = 322,
    dx = (right - left) / bars.length;
  const x = (t) => left + (right - left) * t,
    y = (v) => 166 - ((v - w.low) * 30) / w.step,
    py = (p) => y((p / w.start - 1) * 100);
  const ticks = Array.from({ length: 6 }, (_, i) => {
    const v = +(w.low + i * w.step).toFixed(2),
      p = Math.round(w.start * (1 + v / 100));
    return `<path d="M36 ${y(v)}H338" stroke="${v === 0 ? "#a2bbdc88" : "#bedcff27"}" stroke-dasharray="${v === 0 ? "4 3" : "none"}"/><text x="30" y="${y(v) + 4}" text-anchor="end">${p}</text><text x="373" y="${y(v) + 4}" text-anchor="end">${v}%</text>`;
  }).join("");
  const times = w.labels
    .map((label, i) => {
      const px = x(demo.period === 2 ? [0, 2 / 7, 4 / 7, 6 / 7, 1][i] : i / 4);
      return `<path d="M${px} 12V202" stroke="#dbeaff20" stroke-dasharray="2 3"/><text x="${px}" y="218" text-anchor="middle">${label}</text>`;
    })
    .join("");
  const maxVol = Math.max(...bars.map((b) => b.volume));
  const candles = bars
    .map((b, i) => {
      const cx = x((i + 0.5) / bars.length),
        color = b.close >= b.open ? "#51bddf" : "#fa687f",
        h = (b.volume / maxVol) * 27;
      return `<g fill="${color}"><path stroke="${color}" d="M${cx} ${py(b.high)}V${py(b.low)}"/><rect x="${cx - dx * 0.36}" width="${dx * 0.72}" y="${Math.min(py(b.open), py(b.close))}" height="${Math.max(1.2, Math.abs(py(b.open) - py(b.close)))}"/><rect x="${cx - dx * 0.36}" width="${dx * 0.72}" y="${202 - h}" height="${h}" opacity=".62"/></g>`;
    })
    .join("");
  const lines = bots
    .map(({ color, returns }, i) => {
      const values = returns[demo.period],
        end = y(values.at(-1)),
        width = i === demo.bot ? 2.6 : 2;
      const points = values
        .map((v, j) => [x(j / (values.length - 1)), y(v)].join(","))
        .join(" ");
      return `<g stroke-linejoin="round" stroke-linecap="round" fill="none"><polyline points="${points}" stroke="#070f22a8" stroke-width="${width + 2}"/><polyline points="${points}" stroke="${color}" stroke-width="${width}"/></g><circle cx="${right}" cy="${end}" r="3" fill="${color}"/><text x="328" y="${end + 4}" fill="${color}" font-weight="700">${"ABC"[i]}</text>`;
    })
    .join("");
  return `<div class="ohlc"><b>${w.minutes / w.count >= 60 ? w.minutes / w.count / 60 + "h" : w.minutes / w.count + "m"}</b>${barReadout(bars.at(-1))}</div>
 <svg class="market" viewBox="0 0 376 224" preserveAspectRatio="none" role="slider" tabindex="0" aria-label="ETH price and bot returns. Drag or use arrow keys to inspect candles." aria-valuemin="1" aria-valuemax="${w.count}" aria-valuenow="${w.count}" fill="#acbfd9">
 ${ticks}${times}<text x="3" y="200">Vol</text><g opacity=".83">${candles}</g>${lines}<g class="cursor"></g></svg>
 <div class="chartKey"><span>↖ ETH / USDC</span><span>Strategy return ↗</span></div>`;
}
function inspectBar(svg, index) {
  const w = windows[demo.period],
    i = Math.max(1, Math.min(w.count, index)),
    bar = priceBars(w)[i - 1],
    t = i / w.count;
  const x = 39 + (283 * (i - 0.5)) / w.count,
    y = 166 - (((bar.close / w.start - 1) * 100 - w.low) * 30) / w.step;
  const ago = ((w.count - i) * w.minutes) / w.count;
  const time = ago === 0 ? "Now" : ago >= 60 ? `−${ago / 60}h` : `−${ago}m`;
  const returns = bots.map((b) => interpolate(b.returns[demo.period], t));
  svg.setAttribute("aria-valuenow", i);
  svg.setAttribute(
    "aria-valuetext",
    time +
      ", ETH " +
      bar.close +
      ", " +
      returns.map((r, j) => bots[j].name + " " + r.toFixed(2) + "%").join(", "),
  );
  svg.querySelector(".cursor").innerHTML =
    `<path d="M${x} 9V202M36 ${y}H338" stroke="#eff8ffc0" stroke-dasharray="3 3"/><circle cx="${x}" cy="${y}" r="3" fill="white"/>`;
  const wrap = svg.parentElement;
  wrap.querySelector(".ohlc").innerHTML = `<b>${time}</b>${barReadout(bar)}`;
  wrap.querySelector(".chartKey").innerHTML = returns
    .map(
      (r, j) =>
        `<b style="color:${bots[j].color}">${"ABC"[j]} ${r > 0 ? "+" : ""}${r.toFixed(2)}%</b>`,
    )
    .join("");
}
function scrub(e) {
  const svg = e.target.closest("svg.market");
  if (!svg) {
    if (
      e.type === "pointerdown" &&
      document.querySelector(".market .cursor path")
    )
      document.querySelector(".chartWrap").innerHTML = chart();
    return;
  }
  if (e.type === "pointerdown") svg.setPointerCapture(e.pointerId);
  else if (!svg.hasPointerCapture(e.pointerId)) return;
  const rect = svg.getBoundingClientRect();
  inspectBar(
    svg,
    Math.floor(
      ((((e.clientX - rect.left) / rect.width) * 376 - 39) / 283) *
        windows[demo.period].count,
    ) + 1,
  );
}
document.addEventListener("pointerdown", scrub);
document.addEventListener("pointermove", scrub);
document.addEventListener("keydown", (e) => {
  if (
    !e.target.matches?.("svg.market") ||
    !["ArrowLeft", "ArrowRight"].includes(e.key)
  )
    return;
  e.preventDefault();
  inspectBar(
    e.target,
    Number(e.target.getAttribute("aria-valuenow")) +
      (e.key === "ArrowRight" ? 1 : -1),
  );
});
function tradingDeck() {
  const bot = bots[demo.bot],
    [lo, hi, n] = grids[demo.grid];
  const rows = bots
    .map((b, i) => {
      const ret = b.returns[demo.period].at(-1);
      return `<button class="botRow" style="--lineColor:${b.color}" data-go="deck-bot${i}" aria-pressed="${demo.bot === i}"><b>${"ABC"[i]}</b><span>${b.name}<small>${b.rule}${b.running ? "" : " · Paused"}</small></span><strong>${ret > 0 ? "+" : ""}${ret.toFixed(2)}%</strong>${icon(demo.bot === i ? "check" : "chevron-right")}</button>`;
    })
    .join("");
  return `<div class="marketTop"><div><small>ETH / USDC · Simulated</small><h2>$3,250.00 <em class="buy">+${((3250 / windows[demo.period].start - 1) * 100).toFixed(2)}%</em></h2></div>
 <div class="periods">${["1H", "1D", "1W"].map((t, i) => deckButton("period" + i, t, i === demo.period ? "chosen" : "")).join("")}</div></div>
 <div class="chartWrap">${chart()}</div>
 <div class="botList">${rows}</div>
 <button class="deckCTA backtest" disabled>${icon("orbit")} Backtest strategies</button>
 <div class="agentRow"><button class="botDetails" data-go="deck-rules"><span>${bot.name} · ${bot.running ? "Running" : "Paused"}<small>${demo.bot === 0 ? `Grid $${lo} – $${hi} · ${n} intervals` : bot.rule + " rules"}</small></span>${icon("chevron-right")}</button>${deckButton("run", deckIcon(bot.running ? "pause" : "play") + (bot.running ? "Pause" : "Resume"), "agentToggle")}</div>
 <div class="shortcuts"><button data-go="budget">20 USDC shared cap ${icon("chevron-right")}</button><button data-go="signature">ML-DSA ${icon("chevron-right")}</button></div>`;
}
function pqDeck() {
  return `<div class="vault"><div class="holo"><i></i><i></i><i></i><img src="assets/pod-blue.png" alt="PQ vault"></div>
 <small>Long-term savings</small><strong>${money(total(accounts[2]))}</strong></div>
 ${deckButton("address", "AA address　0x7A31…B04E " + icon("chevron-right"), "address")}
 <div class="moduleLines">${unitLine("lean", "leanSPHINCS", "Post-quantum signature", deckIcon("shield"))}
 ${unitLine("deck-audit", "Permission checks", demo.revoked ? "No active approvals" : "1 approval to review", icon("layers-3"))}
 ${unitLine("assets", "Vault assets", accounts[2].eth + " ETH · " + accounts[2].usdc + " USDC", icon("wallet"))}</div>
 <button class="deckCTA" data-go="migrate">${icon("arrow-down-left")} Migrate assets to PQ</button>`;
}
function privacyDeck() {
  return `<div class="privacyHero">
 <svg class="waves" viewBox="0 0 340 170" aria-hidden="true">${Array.from({ length: 32 }, (_, i) => `<ellipse cx="170" cy="85" rx="${55 + i * 3.3}" ry="${64 - i * 0.92}" transform="rotate(${Math.sin(i / 6) * 17} 170 85)" fill="none" stroke="#82ffde" opacity="${0.15 + i * 0.012}" stroke-width=".8"/>`).join("")}</svg>
 ${deckButton("mask", deckIcon(demo.hidden ? "lock" : "eye") + '<span class="sr">Toggle balance visibility</span>', "lock")}
 </div><div class="maskSum"><small>Privacy Pod balance</small>${deckButton("mask", (demo.hidden ? "••••••" : money(total(accounts[3]))) + " " + deckIcon("eye"))}<small>${demo.hidden ? "Tap to reveal" : "Tap to hide"} · On this screen only</small></div>
 <div class="privateActions">${deckButton("privateSend", icon("arrow-up-right") + " Send")}${deckButton("receive", icon("arrow-down-left") + " Receive")}</div>
 <div class="moduleLines">${unitLine("stealth", "Stealth addresses", "A fresh address for each receipt", icon("orbit"))}
 ${unitLine("proof", "ZK proofs", "Verify a payment privately", deckIcon("shield"))}</div>
 <small class="notice">Preview only. Transfers are not shielded.</small>`;
}
function deckAction(id) {
  const refresh = () => {
    const pos = document.querySelector(".deck")?.scrollTop || 0;
    navigate("cockpit");
    screenView.querySelector(".deck").scrollTop = pos;
  };
  const popup = (title, detail, action = "close", label = "Done") =>
    show(title, `<p>${detail}</p>${primary(action, label)}`);
  if (id.startsWith("key")) {
    const k = id.slice(3),
      next =
        k === "del"
          ? demo.amount.slice(0, -1)
          : (demo.amount + k).replace(/^0+(?=\d)/, "").replace(/^\./, "0.");
    if (/^\d{0,6}(\.\d{0,2})?$/.test(next)) demo.amount = next;
    document.querySelector("#payAmount").textContent = demo.amount || "0.00";
    document
      .querySelector("#payAmount")
      .style.setProperty("--digits", demo.amount.length || 5);
    return;
  }
  if (id === "contact")
    return show(
      "Pay a contact",
      contacts
        .map((c, i) => item("deck-to" + i, "wallet", c, "Demo contact"))
        .join(""),
    );
  if (id.startsWith("to")) demo.contact = Number(id.slice(2));
  if (id === "alert") demo.alerts = !demo.alerts;
  if (id === "review" || id === "pay") {
    const a = accounts[0],
      price = Number(demo.amount),
      name = contacts[demo.contact];
    if (!price || price > a.usdc)
      return popup(
        "Check the amount",
        "Enter a positive amount within your available USDC balance.",
      );
    if (id === "review")
      return popup(
        "Review payment",
        `Pay ${price.toFixed(2)} USDC to ${name} on Ethereum.<br>Chained WOTS · Simulated signature<br>No real funds will move.`,
        "deck-pay",
        "Confirm demo payment",
      );
    a.usdc = (units(a.usdc) - units(price)) / scale;
    const summary = `${price.toFixed(2)} USDC · Pocket Pod → ${name}`;
    transfers.unshift({ from: a, summary });
    demo.amount = "";
    refresh();
    return popup(
      demo.alerts ? "Trusty spend alert" : "Demo payment",
      summary + "<br>" + decimals(a.usdc) + " USDC remaining.",
    );
  }
  if (id.startsWith("period")) demo.period = Number(id.slice(-1));
  if (id.startsWith("bot")) demo.bot = Number(id.slice(-1));
  if (id === "run") bots[demo.bot].running = !bots[demo.bot].running;
  if (id === "rules") {
    if (!demo.bot)
      return show(
        "DeepSeek · Grid trading",
        item(
          "deck-grid",
          "layers-3",
          "Grid settings",
          "Adjust price range and spacing",
        ) +
          item(
            "deck-suggest",
            "orbit",
            "Review agent suggestion",
            "Preview a different grid",
          ),
      );
    return popup(
      bots[demo.bot].name + " · " + bots[demo.bot].rule,
      demo.bot === 1
        ? "This demo follows upward price trends and exits when momentum fades."
        : "This demo buys below a moving average and sells as the price returns to it.",
    );
  }
  if (id === "grid")
    return show(
      "Grid strategy",
      grids
        .map(([lo, hi, n], i) =>
          item(
            "deck-set" + i,
            i === demo.grid ? "check" : "layers-3",
            "$" + lo + " – $" + hi,
            n + " intervals · $" + (hi - lo) / n + " spacing",
          ),
        )
        .join(""),
    );
  if (id === "suggest") {
    const next = demo.grid === 0 ? 1 : 0,
      [lo, hi, n] = grids[next];
    return popup(
      "Agent suggestion",
      `Try ${n} intervals from $${lo} to $${hi}. ${next === 1 ? "A tighter grid can trigger more trades and fees." : "A wider grid leaves more room for price swings."} The 20 USDC cap stays in place. This is a simulated strategy.`,
      "deck-set" + next,
      "Apply to demo",
    );
  }
  if (id.startsWith("set")) demo.grid = Number(id.slice(-1));
  if (id === "address")
    return popup(
      "AA address",
      "Ethereum · Demo account<br><code>0x7A31…B04E</code><br>This placeholder cannot receive funds. The leanSPHINCS Unit represents the account’s signing policy.",
    );
  if (id === "audit")
    return demo.revoked
      ? popup("Permission checks", "No active approvals in this demo.")
      : popup(
          "Review approval",
          "Sample exchange · 100 USDC allowance<br>This app can spend up to the approved amount. You can revoke it in this demo.",
          "deck-revoke",
          "Revoke demo approval",
        );
  if (id === "revoke") demo.revoked = true;
  if (id === "mask") demo.hidden = !demo.hidden;
  if (id === "privateSend")
    return popup(
      "Private payment preview",
      "Send 5 USDC to Luna using a one-time address. A proof would be checked before settlement. This example uses sample data and cannot submit a payment.",
      "deck-proof",
      "Preview proof",
    );
  if (id === "proof")
    return popup(
      "Proof preview",
      "A verifier would check the payment against the protocol rules. No proof was generated and no funds moved.",
    );
  if (id === "receive" || id === "fresh") {
    if (id === "fresh") demo.receipt++;
    return popup(
      "Stealth receipt",
      `Demo address #${demo.receipt}<br><code>0x${((demo.receipt * 7919) % 65536).toString(16).padStart(4, "0")}…${((demo.receipt * 13591) % 65536).toString(16).padStart(4, "0")}</code><br>Illustration only. Do not send funds to this address.`,
      "deck-fresh",
      "Preview another address",
    );
  }
  refresh();
}

// A fictional, precomputed example. No request is sent to a signer.
const signingSample = {
  account: "0x6c21a8049fb371ba7803d0e3295c613cea14b72f",
  delegate: "0x91d7a3b7dcef318a0e61a6be2ca96b95aedf380c",
  recipient: "0x43fa785b4e1af93828ed015943bc62c91228e9d1",
  nonce: 17,
};
const shortID = (addr) => addr.slice(0, 6) + "…" + addr.slice(-4);
function signingFields() {
  const { account, delegate, recipient, nonce } = signingSample;
  return `<div class="signData"><p>The authorization covers these three fields.</p>
 <dl><dt>Chain ID</dt><dd>1 · Ethereum</dd><dt>Delegate address</dt><dd>${delegate}</dd><dt>Nonce</dt><dd>${nonce}</dd></dl>
 <p>Request context</p><dl><dt>Signing account (EOA)</dt><dd>${account}</dd><dt>Destination found in the sample code</dt><dd>${recipient}</dd></dl>
 <small>The destination comes from the delegate’s behavior. It is not a field in the authorization. All addresses are fictional examples.</small></div>${primary("close", "Back to review")}`;
}
function signing() {
  const { account, delegate, recipient, nonce } = signingSample;
  return `<div class="deck signReview">
 <div class="reviewHead">${deckIcon("shield")} Signature request <span>Demo</span></div>
 <div class="requestBody">
 <div class="origin"><small>Requested by rewards.example</small><h2>“Claim your reward”</h2></div>
 <button class="signedPayload" data-go="signed-fields">
 <span class="payloadHeading">EIP-7702 delegation ${icon("chevron-right")}</span>
 <span>Signing account <code>${shortID(account)}</code></span>
 <span>Delegate contract <code>${shortID(delegate)}</code></span>
 <span>Network <b>Ethereum · Chain 1</b></span>
 <span>Nonce <b>${nonce}</b></span></button>
 <section class="trustyVerdict">
 <div class="verdictTitle"><div class="scanner"><img src="assets/robot.png" alt=""></div><div><small>Trusty signature check</small><h2>Phishing detected</h2></div></div>
 <p>This request lets another contract run code as your account. It doesn’t claim a reward.</p>
 <div class="flowTitle">Simulated deposit</div>
 <div class="drainFlow">
 <div><b>+1 ETH</b><small>Incoming</small></div>${icon("arrow-right")}
 <div><b>Your EOA</b><small>0 ETH kept</small></div>${icon("arrow-right")}
 <div><b>${shortID(recipient)}</b><small>Gets 1 ETH</small></div>
 </div>
 <p>If activated, this code would forward future ETH deposits to that address whenever they trigger it. No new signature needed.</p>
 </section></div>
 <div class="blockFoot"><strong>${deckIcon("lock")} Signing blocked</strong>
 <button class="deckCTA" data-go="reject-demo">Reject request</button>
 <small>Simulated check · No wallet connected</small></div></div>`;
}
