const screenView = document.querySelector("#screen");
const sheet = document.querySelector("#sheet");
const accounts = [
  {
    name: "Pocket Pod",
    description: "For everyday spending.",
    features: ["wots", "daily"],
    eth: 0,
    usdc: 50,
    color: "orange",
  },
  {
    name: "Trading Pod",
    description: "Automated trading · $20 budget.",
    features: ["trader", "grid", "budget", "signature"],
    eth: 0,
    usdc: 20,
    color: "purple",
  },
  {
    name: "PQ Pod",
    description: "Protect long-term savings.",
    features: ["lean", "audit"],
    eth: 3.2,
    usdc: 2180,
    color: "blue",
  },
  {
    name: "Privacy Pod",
    description: "For private payments.",
    features: ["stealth", "proof"],
    eth: 0,
    usdc: 0,
    color: "green",
  },
];
const unitCatalog = {
  stealth: ["Stealth addresses", "Receive at a fresh address each time"],
  proof: ["ZK proofs", "Verify private payments"],
  wots: ["Chained WOTS", "One-time payment signatures"],
  daily: ["Spend alerts", "Track everyday payments"],
  trader: ["AI trading agent", "Automated trade execution"],
  grid: ["Grid strategy", "Place orders at preset price levels"],
  budget: ["Budget guard", "$20 USDC trading limit"],
  signature: ["ML-DSA", "Post-quantum signatures"],
  lean: ["leanSPHINCS", "Post-quantum signatures"],
  audit: ["Permission checks", "Review token approvals"],
};
function unitSummary(account) {
  return account.features
    .slice(0, 2)
    .map((key) => unitCatalog[key][0])
    .join(" · ");
}
const podColors = ["green", "gold", "pink", "orange", "purple", "blue"];

function sprite(type, color) {
  const asset = type === "robot" ? "robot" : "pod-" + color;
  return `<span class="sprite"><img alt="" draggable="false" src="assets/${asset}.png"></span>`;
}

function colorPicker() {
  const options = podColors
    .map(
      (color, index) => `
    <label>
      <input type="radio" name="color" value="${color}" aria-label="${color}" ${index === 0 ? "checked" : ""}>
      ${sprite("chamber", color)}
    </label>`,
    )
    .join("");
  return `<fieldset class="palette"><legend>AA Pod color</legend>${options}</fieldset>`;
}

const icon = (name) =>
  `<i aria-hidden="true" class="icon" style="--src:url(${icons[name]})"></i>`;
const mark = '<span class="mark"></span>';
const help = `<button data-go="help" class="help" aria-label="What is an AA Pod?">${icon("circle-help")}</button>`;
const round = (action, glyph, label) =>
  `<button class="round" data-go="${action}" aria-label="${label}">${icon(glyph)}</button>`;
const money = (value) =>
  value.toLocaleString("en-US", { style: "currency", currency: "USD" });
const total = (a) => a.eth * 3250 + a.usdc;
let active = 0;
let mapPage = 0;
function object(type, x, y, size, action, label, color, caption = "") {
  return `<button aria-label="${label}" class="object ${type}" data-go="${action}" style="left:${x}%;top:${y}%;width:${size}%">${sprite(type, color)}${caption ? '<span class="place">' + caption + "</span>" : ""}</button>`;
}
function welcome() {
  return `<header><div class="brand">${mark} Trusty</div><button class="tag" data-go="planet">Explore ${icon("orbit")}</button></header>
  <div class="intro"><h1>Hi, I’m Trusty.</h1><p>Let’s build your first AA Pod ${help}</p></div>
  ${object("robot", 49, 70, 39, "create", "Talk to Trusty")}
  <div class="foot"><button class="primary" data-go="create">Create an AA Pod ${icon("arrow-right")}</button><button class="secondary" data-go="restore">Restore an AA Pod</button></div>`;
}
function home() {
  const a = accounts[active];
  const hasTrusty = a.assistant !== false;
  return `<header>${round("switch", "layers-3", "Switch AA Pods")}
  <button class="identity" data-go="switch">${a.name} ${icon("chevron-down")}</button>
  ${round("planet", "orbit", "My planet")}</header>
  <div class="hud">AA Pod ${help} · Ethereum demo
    <button data-go="assets">${money(total(a))} ${icon("chevron-right")}</button>
  </div>
  ${object("chamber", hasTrusty ? 59 : 50, 63, 69, "units", active < 4 ? "Open " + a.name : "Installed Units", a.color)}
  ${hasTrusty ? object("robot", 22, 77, 29, "ask", "Ask Trusty or hold for tools") : ""}
  <button class="beacon" data-go="units"><span></span>Units · ${unitSummary(a)}</button>
  ${hasTrusty ? `<button class="hint" data-go="tools">Hold Trusty for tools</button>` : ""}
  <button class="inventory" data-go="assets">${icon("wallet")} Assets</button>`;
}
function assets(a) {
  return `<p>${a.name} · Ethereum demo</p>
  <div class="asset"><span class="coin eth">♦</span><div>Ethereum<small>${a.eth} ETH</small></div><div>${money(a.eth * 3250)}<small>$3,250.00</small></div></div>
  <div class="asset"><span class="coin">＄</span><div>USD Coin<small>${a.usdc} USDC</small></div><div>${money(a.usdc)}<small>$1.00</small></div></div>
  ${item("send", "arrow-up-right", "Send", "Review a payment")}
  ${item("receive", "arrow-down-left", "Receive", "Receiving address")}
  ${item("migrate", "wallet", "Migrate to PQ", "From an external EOA")}
  ${item("activity", "orbit", "Activity", "Transfer history")}`;
}
// Positions refer to the clearings along the road in planet.png.
const landingSites = [
  [69.2, 46.3, 5.6],
  [24.8, 54, 12],
  [51, 70, 22],
  [70, 60.9, 14],
];

function planet() {
  return `<header>${round("switch", "layers-3", "Switch AA Pods")}${round("home", "x", "Back to AA Pod")}</header>
  <div class="map-title"><h1>My planet</h1><p>${accounts.length} AA Pods · ${money(accounts.reduce((sum, a) => sum + total(a), 0))}</p></div>
  <div class="terrain">
  ${landingSites
    .map(([x, y, w], i) => {
      const index =
          mapPage * landingSites.length +
          (mapPage === 0 ? [3, 0, 2, 1][i] : [1, 2, 0, 3][i]),
        a = accounts[index];
      if (!a) return "";
      return object(
        "chamber",
        x,
        y,
        w,
        "pick" + index,
        a.name,
        a.color,
        `<strong>${a.name}</strong><small>${unitSummary(a)}</small>`,
      );
    })
    .join("")}
  </div>
  ${object("robot", 19, 78, 15, "ask", "Ask Trusty")}
  ${accounts.length > landingSites.length ? `<button style="position:absolute;right:6%;top:80%" class="tag" data-go="next">Sites ${mapPage + 1} / ${Math.ceil(accounts.length / landingSites.length)} ${icon("arrow-right")}</button>` : ""}
  <div class="foot"><button class="primary" data-go="create">${icon("plus")} Create an AA Pod</button></div>`;
}
function navigate(view) {
  sheet.close();
  screenView.className = view;
  screenView.innerHTML = { welcome, home, planet, cockpit, signing }[view]();
}
const item = (action, glyph, title, detail) =>
  `<button class="item" data-go="${action}">${icon(glyph)}<span>${title}<small>${detail}</small></span>${icon("chevron-right")}</button>`;
const primary = (action, title) =>
  `<button class="primary" data-go="${action}">${title}</button>`;
function show(title, body, mode = "glass") {
  sheet.className = mode;
  sheet.scrollTop = 0;
  sheet.innerHTML = `<div class="row"><h2 id="title">${title}</h2>${round("close", "x", "Close")}</div>${body}`;
  sheet.setAttribute("aria-labelledby", "title");
  if (!sheet.open) sheet.showModal();
}
const previews = {
  stealth: [
    "Stealth addresses",
    "Each payment goes to a new address so observers have a harder time linking receipts to you. Demo only.",
  ],
  proof: [
    "ZK proofs",
    "A compatible payment protocol could verify a transfer without revealing the amount publicly. This preview does not generate proofs or hide transactions.",
  ],
  daily: [
    "Spend alerts",
    "Trusty can flag unexpected payments from your everyday wallet. This is a preview.",
  ],
  grid: [
    "Grid strategy",
    "The demo agent places buy and sell orders at preset price intervals within a chosen range.",
  ],
  budget: [
    "Budget guard",
    "The demo agent’s budget is capped at 20 USDC, even when this AA Pod holds more.",
  ],
  lean: [
    "leanSPHINCS",
    "A hash-based post-quantum signature scheme for the savings AA Pod. Demo only.",
  ],
  audit: [
    "Permission checks",
    "Review which apps can spend tokens from this AA Pod before you approve a new request. Demo only.",
  ],
  trader: [
    "Trading agent",
    "Demo strategy · $20 USDC budget. The agent can trade only within this AA Pod.",
  ],
  wots: [
    "Chained WOTS",
    "Each payment uses a one-time signing key and commits to the next one. This demo illustrates the idea without generating keys or signing payments.",
  ],
  help: [
    "What is an AA Pod?",
    "An AA Pod is a customizable smart contract account built with account abstraction (AA). It has its own address, assets and rules. You can add features called Units.",
  ],
  restore: [
    "Restore an AA Pod",
    "In the live wallet, you would use a backup to recover your account. Here you can open a sample account without entering any secrets.",
  ],
  send: [
    "Send · Demo",
    "Choose an asset and review the recipient, network and fee before signing. This preview uses sample balances only.",
  ],
  receive: [
    "Receive · Demo",
    "Your receiving address will appear here once the wallet has checked the deployed account and its signing key.",
  ],
  signature: [
    "PQ signature",
    "ML-DSA is the proposed signing scheme for this demo. No real key is stored.",
  ],
};
const transfers = [];
const scale = 1e6;
const units = (value) => Math.round(value * scale);
const decimals = (value) => Number(value.toFixed(6)).toString();
function podSelect(label, id, selected) {
  const options = accounts
    .map(
      (account, index) =>
        `<option value="${index}" ${selected === index ? "selected" : ""}>${account.name}</option>`,
    )
    .join("");
  return `<label>${label}<select name="${id}">${options}</select></label>`;
}
function transferForm() {
  const destination = active === 0 ? 1 : 0;
  show(
    "Move between Pods",
    `
    <form class="move">
      ${podSelect("From", "source", active)}
      ${podSelect("To", "destination", destination)}
      <label>Asset<select name="token"><option value="usdc">USDC</option><option value="eth">ETH</option></select></label>
      <label>Amount<input name="amount" inputmode="decimal" autocomplete="off" placeholder="0.00" required></label>
      <div class="row"><small aria-live="polite"></small><button type="button" class="max">Max</button></div>
      <button class="primary">Review transfer</button>
    </form>`,
  );
  const form = sheet.querySelector("form");
  const { source, destination: target, token, amount } = form.elements;
  const available = () => accounts[source.value][token.value];
  function refresh() {
    for (const option of target.options)
      option.disabled = option.value === source.value;
    if (target.value === source.value)
      target.value = source.value === "0" ? "1" : "0";
    form.querySelector("small").textContent =
      `Available: ${decimals(available())} ${token.value.toUpperCase()} · Demo`;
    amount.setCustomValidity("");
  }
  form.oninput = refresh;
  form.querySelector(".max").onclick = () => {
    amount.value = decimals(available());
    refresh();
  };
  refresh();
  form.onsubmit = (event) => {
    event.preventDefault();
    const value = amount.value.trim();
    const count = units(Number(value));
    if (
      !/^(?:\d+\.?\d{0,6}|\.\d{1,6})$/.test(value) ||
      count <= 0 ||
      count > units(available())
    ) {
      amount.setCustomValidity(
        count > units(available())
          ? "Insufficient balance."
          : "Enter a positive amount with up to six decimals.",
      );
      amount.reportValidity();
      return;
    }
    const from = accounts[source.value],
      to = accounts[target.value],
      asset = token.value;
    if (from === to) return;
    const summary = `${decimals(count / scale)} ${asset.toUpperCase()} · ${from.name} → ${to.name}`;
    show(
      "Review transfer",
      `<p>${summary}</p><small>Demo balances only · No network fee</small><button class="primary confirm">Confirm transfer</button>`,
    );
    sheet.querySelector(".confirm").onclick = () => {
      from[asset] = (units(from[asset]) - count) / scale;
      to[asset] = (units(to[asset]) + count) / scale;
      transfers.unshift({ from, to, summary });
      navigate(screenView.className);
      show(
        "Demo transfer complete",
        `<p>${summary}</p>${primary("switch", "My AA Pods")}`,
      );
    };
  };
}
function migrationForm() {
  show(
    "Migrate to PQ",
    `<div class="move">
    <p>Move assets from your original wallet (EOA) to a post-quantum AA Pod.</p>
    ${podSelect("Destination", "target", 2)}
    <button class="primary">Preview migration</button>
  </div>`,
  );
  sheet.querySelector(".primary").onclick = () => {
    const target = accounts[sheet.querySelector("select").value];
    show(
      "Migration preview",
      `<p>External EOA → ${target.name}</p>
      <ol><li>Connect your original wallet via WalletConnect.</li><li>Bind your post-quantum key and review delegation.</li><li>Verify the destination, select assets and confirm in your original wallet.</li></ol>
      <small>Demo only. No wallet connection or signing.</small>${item("signing", "layers-3", "Try a phishing example", "Trusty checks an EIP-7702 request")}${primary("switch", "My AA Pods")}`,
    );
  };
}

let signingOrigin = "home";
function handle(action) {
  if (action === "signing") {
    signingOrigin = screenView.className;
    return navigate("signing");
  }
  if (action === "reject-demo") {
    navigate(signingOrigin);
    return show(
      "Request rejected",
      "<p>Nothing was signed. Your account permissions and balances are unchanged.</p>" +
        primary("close", "Done"),
    );
  }
  if (action === "signed-fields")
    return show("Authorization details", signingFields());

  if (action === "units" && active < 4) return navigate("cockpit");
  if (action.startsWith("deck-")) return deckAction(action.slice(5));
  if (action === "transfer") return transferForm();
  if (action === "migrate") return migrationForm();
  if (action === "activity") {
    const account = accounts[active];
    const history = transfers.filter(
      (t) => t.from === account || t.to === account,
    );
    return show(
      "Activity · Demo",
      history.length
        ? history.map((t) => "<p>" + t.summary + "</p>").join("")
        : "<p>No transfers yet.</p>",
    );
  }
  if (action === "next") {
    mapPage = (mapPage + 1) % Math.ceil(accounts.length / landingSites.length);
    return navigate("planet");
  }
  if (action === "planet") mapPage = Math.floor(active / landingSites.length);
  if (action === "close") return sheet.close();
  if (["welcome", "planet", "home"].includes(action)) return navigate(action);
  if (action.startsWith("pick") || action.startsWith("open")) {
    active = Number(action.slice(4));
    return navigate(action.startsWith("open") && active < 4 ? "cockpit" : "home");
  }
  if (action === "switch") {
    const pods = accounts
      .map(
        (account, index) => `
      <button class="pod-choice" data-go="open${index}" aria-current="${index === active}">
        <span class="pod-thumbnail" >${sprite("chamber", account.color)}</span>
        <span class="pod-copy"><strong>${account.name} ${index === active ? icon("check") : ""}</strong>
          <small>${account.description}</small><span class="pod-units">${unitSummary(account)}</span>
        </span>
      </button>`,
      )
      .join("");
    show(
      "My AA Pods",
      `<nav class="pod-list" aria-label="Choose an AA Pod">${pods}</nav>
      <div class="pod-actions">
        <button data-go="transfer">${icon("arrow-up-right")} Move assets between Pods</button>
        <button data-go="migrate">${icon("arrow-down-left")} Migrate assets to PQ</button>
      </div>
      <nav class="drawer-links" aria-label="Navigation">
        <button data-go="planet">${icon("orbit")} My Planet</button>
        <button data-go="create">${icon("plus")} Create an AA Pod</button>
        <button data-go="welcome">${icon("arrow-left")} Welcome</button>
      </nav>`,
      "drawer",
    );
    sheet
      .querySelector('[aria-current="true"]')
      .scrollIntoView({ block: "nearest" });
    return;
  }
  if (action === "create")
    return show(
      "Build your AA Pod",
      `<p>Start with a sample AA Pod. Your choices last until you reload this demo.</p><label>AA Pod name<input id="name" maxlength="16" placeholder="e.g. Travel Pod" required></label>${colorPicker()}<p>Included Units · ML-DSA, permission checks and ERC-20</p><label><input type="checkbox" id="assistant" style="width:auto" checked> Trusty assistant</label>${primary("build", "Create demo AA Pod")}`,
    );
  if (action === "build") {
    const name = sheet.querySelector("#name").value.trim();
    if (!name) return sheet.querySelector("#name").focus();
    const safeName = document.createElement("span");
    safeName.textContent = name;
    accounts.push({
      name: safeName.innerHTML.replaceAll('"', "&quot;"),
      features: ["signature", "audit"],
      eth: 0,
      usdc: 0,
      color: sheet.querySelector('input[name="color"]:checked').value,
      description: sheet.querySelector("#assistant").checked
        ? "PQ signing with Trusty’s guidance."
        : "Sign transactions with a post-quantum key.",
      assistant: sheet.querySelector("#assistant").checked,
    });
    active = accounts.length - 1;
    return navigate("home");
  }
  if (action === "assets") return show("Assets", assets(accounts[active]));
  if (action === "tools") {
    const commands = [
      ["assets", "wallet", "Assets"],
      ["send", "arrow-up-right", "Send"],
      ["receive", "arrow-down-left", "Receive"],
      ["migrate", "orbit", "Migrate to PQ"],
      ["units", "layers-3", "Units"],
    ];
    return show(
      "Trusty tools",
      commands
        .map(
          ([key, glyph, label]) =>
            `<button class="command" data-go="${key}">${icon(glyph)}${label}</button>`,
        )
        .join(""),
      "tools",
    );
  }
  if (action === "units") {
    const a = accounts[active];
    return show(
      `${a.name} · Units`,
      a.features
        .map((key) => item(key, "layers-3", ...unitCatalog[key]))
        .join("") +
        item("assets", "wallet", "Assets", "ERC-20") +
        (a.assistant === false
          ? ""
          : item("ask", "orbit", "Trusty", "Security assistant")),
      "units",
    );
  }
  if (action === "ask")
    return show(
      "Ask Trusty",
      item(
        "help",
        "circle-help",
        "What is an AA Pod?",
        "How your account works",
      ) +
        item("units", "layers-3", "What’s installed?", "See your Units") +
        item(
          "signing",
          "layers-3",
          "Signature check",
          "Test a phishing request · EIP-7702",
        ) +
        item(
          "migrate",
          "wallet",
          "How do I move assets here?",
          "Review migration steps",
        ),
    );
  const [title, detail] = previews[action];
  show(
    title,
    "<p>" +
      detail +
      "</p>" +
      (action === "restore"
        ? primary("pick0", "Open sample AA Pod")
        : primary("close", "Got it")),
  );
}
let hold;
function cancelHold() {
  if (!hold) return;
  clearTimeout(hold.timer);
  hold.robot.classList.remove("charging");
  hold = null;
}
screenView.addEventListener("pointerdown", (event) => {
  const robot = event.target.closest(".robot");
  if (!robot || event.button !== 0 || !event.isPrimary) return;
  cancelHold();
  robot.setPointerCapture(event.pointerId);
  robot.classList.add("charging");
  hold = {
    robot,
    x: event.clientX,
    y: event.clientY,
    timer: setTimeout(() => {
      cancelHold();
      handle("tools");
    }, 480),
  };
});
screenView.addEventListener("pointermove", (e) => {
  if (hold && Math.hypot(e.clientX - hold.x, e.clientY - hold.y) > 12)
    cancelHold();
});
for (const name of ["pointerup", "pointercancel", "lostpointercapture"])
  screenView.addEventListener(name, cancelHold);
screenView.addEventListener("contextmenu", (e) => {
  if (e.target.closest(".robot")) e.preventDefault();
});
document.addEventListener("click", (event) => {
  if (sheet.open && screenView.contains(event.target)) return;
  const control = event.target.closest("[data-go]");
  if (control) handle(control.dataset.go);
  if (event.target === sheet) {
    const rect = sheet.getBoundingClientRect();
    if (
      sheet.className === "tools" ||
      event.clientY < rect.top ||
      event.clientY > rect.bottom ||
      event.clientX < rect.left ||
      event.clientX > rect.right
    )
      sheet.close();
  }
});
function openPreview() {
  const initial = location.hash.slice(1);
  if (initial === "signing") {
    signingOrigin = "home";
    return navigate("signing");
  }
  const preset = ["pocket", "trading", "pq", "privacy"].indexOf(initial);
  if (preset >= 0) active = preset;
  navigate(
    preset >= 0
      ? "cockpit"
      : ["home", "planet"].includes(initial)
        ? initial
        : "welcome",
  );
}
window.addEventListener("hashchange", openPreview);
openPreview();
