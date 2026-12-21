import { inspectOrFill } from "./fill.js";

const HOST = "org.vigipastore.desktop";
const title = document.getElementById("title");
const message = document.getElementById("message");
const code = document.getElementById("code");
const actions = document.getElementById("actions");
let port;
let reply;
let connectedToken;
let selection;
let running = false;
let stopped = false;
let timer;
let initialized = false;

function show(heading, description, connectionCode) {
  title.textContent = heading;
  message.textContent = description;
  code.hidden = !connectionCode;
  code.textContent = connectionCode ?? "";
  actions.replaceChildren();
}

function button(text, handler, primary = false) {
  const element = document.createElement("button");
  element.type = "button";
  if (primary) element.className = "primary";
  if (typeof text === "string") element.textContent = text;
  else element.append(...text);
  element.addEventListener("click", (event) => {
    if (!event.isTrusted || running) return;
    void run(handler);
  });
  actions.append(element);
  return element;
}

function leave() {
  stopped = true;
  selection = undefined;
  connectedToken = undefined;
  clearTimeout(timer);
  port?.disconnect();
}
window.addEventListener("pagehide", leave, { once: true });

function unavailable() {
  selection = undefined;
  show(
    "Desktop app unavailable",
    "Open VigiPastore on this computer and check Settings → Browser.",
  );
  button("Retry", refresh);
}

function nativeRequest(request) {
  if (stopped || reply) return Promise.resolve({ state: "unavailable" });
  if (!port) {
    const connection = chrome.runtime.connectNative(HOST);
    port = connection;
    port.onMessage.addListener((response) => {
      if (port === connection) reply?.(response);
    });
    port.onDisconnect.addListener(() => {
      // Reading lastError consumes Chrome's generic diagnostic without logging it.
      void chrome.runtime.lastError;
      if (port !== connection) return;
      port = undefined;
      reply?.({ state: "unavailable" });
      if (!running && !stopped) unavailable();
    });
  }
  return new Promise((resolve) => {
    const connection = port;
    const timeout = setTimeout(() => {
      reply?.({ state: "unavailable" });
      port = undefined;
      connection.disconnect();
    }, 2500);
    reply = (response) => {
      clearTimeout(timeout);
      reply = undefined;
      resolve(response);
    };
    try {
      connection.postMessage(request);
    } catch {
      reply({ state: "unavailable" });
      port = undefined;
    }
  });
}

async function run(action) {
  if (running || stopped) return;
  running = true;
  clearTimeout(timer);
  for (const control of actions.querySelectorAll("button"))
    control.disabled = true;
  try {
    await action();
  } catch {
    unavailable();
  } finally {
    running = false;
    if (!stopped && initialized) {
      for (const control of actions.querySelectorAll("button"))
        control.disabled = false;
      timer = setTimeout(() => void run(poll), 750);
    }
  }
}

async function site() {
  const [tab] = await chrome.tabs.query({
    active: true,
    lastFocusedWindow: true,
  });
  if (tab?.id == null || !tab.url) return null;
  try {
    const url = new URL(tab.url);
    if (url.protocol !== "https:" || url.username || url.password) return null;
    return { tab: tab.id, origin: url.origin, url: url.href };
  } catch {
    return null;
  }
}

function sameSite(a, b) {
  return a && b && a.tab === b.tab && a.url === b.url && a.origin === b.origin;
}

function disconnected() {
  selection = undefined;
  show(
    "Connect to VigiPastore",
    "In the desktop app, open Settings → Browser and select Set up Chrome autofill.",
  );
  button("Connect to VigiPastore", connect, true);
}

function handleStatus(response) {
  if (response.state === "ready") return true;
  selection = undefined;
  if (response.state === "locked") {
    show(
      "Vault locked",
      "Unlock your vault in the desktop app, then return here.",
    );
  } else if (response.state === "pending") {
    show(
      "Approve on desktop",
      "Match this code with the one in VigiPastore. You can reopen this popup after approving.",
      response.code,
    );
  } else if (response.state === "connection_pending") {
    show(
      "Connection already pending",
      "Cancel the existing connection request in VigiPastore and try again.",
    );
  } else if (response.state === "disconnected") {
    disconnected();
  } else {
    unavailable();
  }
  return false;
}

async function connect() {
  const fresh = crypto.getRandomValues(new Uint8Array(32));
  connectedToken = [...fresh]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  fresh.fill(0);
  // This random profile authorization is local to the extension and never includes vault data.
  await chrome.storage.local.set({ browserApproval: connectedToken });
  handleStatus(await nativeRequest({ kind: "connect", token: connectedToken }));
}

function renderMatches(response, location) {
  if (!response.rows.length) {
    show("No matching logins", new URL(location.origin).host);
    return;
  }
  show(
    "Choose a login",
    new URL(location.origin).host + " · " + response.vaultName,
  );
  for (const row of response.rows) {
    const label = document.createElement("span");
    const title = document.createElement("strong");
    const login = document.createElement("small");
    title.textContent = row.title;
    login.textContent = row.login;
    label.append(title, login);
    const text = document.createElement("span");
    text.className = "fill-label";
    text.textContent = "Fill";
    button([label, text], () => select(row.id)).className = "login-choice";
  }
}

async function refresh(status) {
  selection = undefined;
  if (!connectedToken) {
    disconnected();
    return;
  }
  status ??= await nativeRequest({ kind: "status", token: connectedToken });
  if (!handleStatus(status)) return;
  const location = await site();
  if (!location) {
    show(
      "Open an HTTPS site",
      "VigiPastore fills logins on matching secure websites.",
    );
    return;
  }
  let survey;
  try {
    [survey] = await chrome.scripting.executeScript({
      target: { tabId: location.tab, frameIds: [0] },
      func: inspectOrFill,
      args: ["inspect", location.url],
      world: "ISOLATED",
    });
  } catch {
    show(
      "Autofill unavailable here",
      "Open a supported login page in the active tab.",
    );
    return;
  }
  if (
    !survey?.result ||
    survey.frameId !== 0 ||
    !survey.documentId ||
    !sameSite(location, await site())
  ) {
    show(
      "No supported sign-in form",
      "Open a page with a username and password form.",
    );
    return;
  }
  const target = {
    tab: location.tab,
    document: survey.documentId,
    origin: location.origin,
  };
  const response = await nativeRequest({
    kind: "matches",
    token: connectedToken,
    target,
  });
  if (response.state !== "matches") {
    handleStatus(response);
    return;
  }
  if (stopped || !sameSite(location, await site())) return stale();
  selection = {
    location,
    target,
    epoch: response.epoch,
    batch: response.batch,
    expires: performance.now() + 25_000,
  };
  renderMatches(response, location);
}

function stale() {
  selection = undefined;
  show(
    "Fill unavailable",
    "The page or vault session changed. Open the extension again to choose a login.",
  );
  button("Refresh", refresh);
}

async function select(record) {
  const current = selection;
  selection = undefined;
  if (
    !current ||
    performance.now() >= current.expires ||
    !sameSite(current.location, await site())
  )
    return stale();

  const response = await nativeRequest({
    kind: "fill",
    token: connectedToken,
    target: current.target,
    batch: current.batch,
    record,
  });
  if (response.state !== "filled") {
    if (response.state === "expired") return stale();
    handleStatus(response);
    return;
  }

  try {
    if (stopped || !sameSite(current.location, await site())) return stale();
    const status = await nativeRequest({
      kind: "status",
      token: connectedToken,
    });
    if (!handleStatus(status)) return;
    if (
      status.epoch !== current.epoch ||
      stopped ||
      !sameSite(current.location, await site())
    )
      return stale();
    let filled;
    try {
      [filled] = await chrome.scripting.executeScript({
        target: {
          tabId: current.target.tab,
          documentIds: [current.target.document],
        },
        func: inspectOrFill,
        args: ["fill", current.location.url, response.login, response.password],
        world: "ISOLATED",
      });
    } catch {
      return stale();
    }
    if (!filled?.result || filled.frameId !== 0) return stale();
    show("Login filled", "Review the form before submitting.");
    window.close();
  } finally {
    response.password = "";
    response.login = "";
  }
}

let previousState;
let previousEpoch;
async function poll() {
  if (!connectedToken) return;
  const response = await nativeRequest({
    kind: "status",
    token: connectedToken,
  });
  if (response.state !== "ready") {
    if (
      selection ||
      previousState !== response.state ||
      response.state === "pending"
    )
      handleStatus(response);
  } else if (
    previousState !== "ready" ||
    previousEpoch !== response.epoch ||
    (selection &&
      (!sameSite(selection.location, await site()) ||
        performance.now() >= selection.expires))
  ) {
    await refresh(response);
  }
  previousState = response.state;
  previousEpoch = response.epoch;
}

void run(async () => {
  await chrome.storage.local.setAccessLevel({
    accessLevel: "TRUSTED_CONTEXTS",
  });
  ({ browserApproval: connectedToken } =
    await chrome.storage.local.get("browserApproval"));
  initialized = true;
  if (connectedToken) await poll();
  else disconnected();
});
