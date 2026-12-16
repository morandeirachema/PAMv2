// The browser extension in a real Chromium (PAMv2's Phase 24).
//
// extension/ was tested under node with a stand-in browser
// (TestExtensionFillsOnlyForAPersonOnTheMappedSite). Here the unpacked
// extension is loaded into a real Chrome or Chromium, configured through its
// own settings page, and put in front of real login forms served over https
// and http, with a real pam-server behind it:
//
//   - a click the page's own script makes fills nothing and reveals nothing;
//   - an unmapped site, and an http page of a site mapped for https, show no
//     button;
//   - a frame inside a page is not offered a button, on a mapped page or not;
//   - a click a person makes fills the form, and the reveal is in the trail.
//
// It needs node 18 or later and nothing else: it speaks the DevTools protocol
// over a pipe, which is how an unpacked extension is loaded into a browser
// that no longer takes --load-extension.
//
//   node extension-chromium.mjs <chrome> <pam-server> <extension dir> <cert.pem> <key.pem>
import { spawn, spawnSync } from "node:child_process";
import { createServer as httpServer } from "node:http";
import { createServer as httpsServer } from "node:https";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const [, , chromeBin, serverBin, extensionDir, certFile, keyFile] = process.argv;
if (!keyFile) {
  console.error("usage: extension-chromium.mjs <chrome> <pam-server> <extension dir> <cert.pem> <key.pem>");
  process.exit(2);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const children = [];
const scratch = mkdtempSync(join(tmpdir(), "pam-ext-"));
let failed = 0;
const pass = (what) => console.log("PASS: " + what);
const check = (ok, what, detail = "") => {
  if (ok) return pass(what);
  failed++;
  console.log("FAIL: " + what + (detail ? " — " + detail : ""));
};
const cleanup = () => {
  for (const c of children) {
    try {
      c.kill("SIGKILL");
    } catch {}
  }
  try {
    rmSync(scratch, { recursive: true, force: true });
  } catch {}
};
process.on("exit", cleanup);
const die = (msg) => {
  console.error("FAIL: " + msg);
  process.exit(1);
};
const until = async (fn, what, ms = 15000) => {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    try {
      last = await fn();
      if (last) return last;
    } catch (e) {
      last = e;
    }
    await sleep(100);
  }
  die("timed out waiting for " + what + (last instanceof Error ? ": " + last.message : ""));
};
const freePort = () =>
  new Promise((res) => {
    const s = httpServer().listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => res(p));
    });
  });

// --- a real pam-server, in memory, with one credential a person may reveal ---
const apiKey = "bootstrap-key-for-the-extension-run";
const apiPort = await freePort();
const base = `http://127.0.0.1:${apiPort}`;
const server = spawn(serverBin, [], {
  env: {
    PATH: process.env.PATH,
    PAM_MASTER_KEY: spawnSync(serverBin, ["-genkey"], { encoding: "utf8" }).stdout.trim(),
    PAM_API_KEY: apiKey,
    PAM_DATABASE_URL: "memory",
    PAM_LISTEN_ADDR: `127.0.0.1:${apiPort}`,
    PAM_SSH_ADDR: "off",
  },
  stdio: ["ignore", "pipe", "pipe"],
});
children.push(server);
let serverLog = "";
server.stdout.on("data", (d) => (serverLog += d));
server.stderr.on("data", (d) => (serverLog += d));
server.on("exit", (code) => {
  if (code !== null && code !== 0) {
    console.error(serverLog.split("\n").slice(-15).join("\n"));
    die("pam-server exited with " + code);
  }
});
const api = async (method, path, key, body) => {
  const r = await fetch(base + path, { method, headers: { "X-API-Key": key }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: r.status, body: json ?? text };
};
const must = async (method, path, key, body, want) => {
  const r = await api(method, path, key, body);
  if (r.status !== want) die(`${method} ${path}: ${r.status} ${JSON.stringify(r.body).slice(0, 300)}`);
  return r.body;
};
await until(async () => (await fetch(base + "/healthz")).ok, "pam-server");
const secret = "Vaulted-Pa55-" + Math.random().toString(36).slice(2);
const target = await must("POST", "/api/targets", apiKey, { name: "intranet", host: "10.0.0.9", port: 22, os_type: "linux", protocol: "ssh" }, 201);
const cred = await must("POST", "/api/credentials", apiKey, { target_id: target.id, username: "svc-intranet", secret }, 201);
await must("POST", "/api/profiles", apiKey, { name: "revealer", capabilities: ["reveal_secret", "read_inventory"] }, 201);
const dana = await must("POST", "/api/users", apiKey, { username: "dana", role: "revealer" }, 201);
const ext = await api("POST", "/api/extension-token", dana.token);
if (ext.status !== 200) die(`minting an extension token: ${ext.status} ${JSON.stringify(ext.body).slice(0, 300)}`);
const reveals = async () => {
  const events = await must("GET", "/api/audit?limit=200", apiKey, null, 200);
  const rows = Array.isArray(events) ? events : events.events || [];
  return rows.filter((e) => e.action === "credential.reveal");
};

// --- real login pages: one over https, one over http ---
const loginForm = `<form><input name="username" autocomplete="username"><input name="password" type="password"><button>Sign in</button></form>`;
const page = (req, res) => {
  const url = new URL(req.url, "http://x");
  res.setHeader("content-type", "text/html; charset=utf-8");
  if (url.pathname === "/login") return res.end(`<!doctype html><title>login</title><h1>Sign in</h1>${loginForm}`);
  if (url.pathname === "/framed") {
    // A page that holds a login form of its own and, in a frame, another site's.
    return res.end(`<!doctype html><title>framed</title>${loginForm}<iframe id="inner" src="${url.searchParams.get("src")}" width="600" height="200"></iframe>`);
  }
  res.statusCode = 404;
  res.end("no");
};
const tls = httpsServer({ cert: readFileSync(certFile), key: readFileSync(keyFile) }, page);
const plain = httpServer(page);
await new Promise((r) => tls.listen(0, "127.0.0.1", r));
await new Promise((r) => plain.listen(0, "127.0.0.1", r));
const httpsPort = tls.address().port;
const httpPort = plain.address().port;
const site = {
  mapped: `https://mapped.example.test:${httpsPort}`,
  mappedOverHTTP: `http://mapped.example.test:${httpPort}`,
  unmapped: `https://unmapped.example.test:${httpsPort}`,
  cleartext: `http://cleartext.example.test:${httpPort}`,
};

// --- a real browser, spoken to over the DevTools pipe ---
const chrome = spawn(
  chromeBin,
  [
    "--headless=new",
    "--remote-debugging-pipe",
    "--enable-unsafe-extension-debugging",
    `--user-data-dir=${join(scratch, "profile")}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-gpu",
    ...(process.env.CI || process.platform === "linux" ? ["--no-sandbox"] : []),
    // Every name under example.test is this machine, and the test's own
    // certificate stands for a site's real one.
    "--host-resolver-rules=MAP *.example.test 127.0.0.1",
    "--ignore-certificate-errors",
    "about:blank",
  ],
  { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] }
);
children.push(chrome);
let chromeErr = "";
chrome.stderr.on("data", (d) => (chromeErr += d));
chrome.on("exit", (code) => {
  if (!finished) {
    console.error(chromeErr.split("\n").slice(-10).join("\n"));
    die("the browser exited early with " + code);
  }
});
let finished = false;
let nextId = 0;
const pending = new Map();
const listeners = [];
let buffered = "";
chrome.stdio[4].on("data", (d) => {
  buffered += d.toString("utf8");
  let i;
  while ((i = buffered.indexOf("\0")) >= 0) {
    const msg = JSON.parse(buffered.slice(0, i));
    buffered = buffered.slice(i + 1);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej, method } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? rej(new Error(method + ": " + msg.error.message)) : res(msg.result);
    } else {
      for (const l of listeners) l(msg);
    }
  }
});
const send = (method, params = {}, sessionId) =>
  new Promise((res, rej) => {
    const id = ++nextId;
    pending.set(id, { res, rej, method });
    chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
  });

// tab opens a page and answers how to look at it and click in it.
const tab = async (url) => {
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sessionId);
  await send("Runtime.enable", {}, sessionId);
  await send("Page.navigate", { url }, sessionId);
  const js = async (expression) => {
    const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error("in the page: " + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    return r.result.value;
  };
  // A click as a person makes one: the browser's own input pipeline, so the
  // page sees a trusted event.
  const clickAt = async (x, y) => {
    for (const type of ["mousePressed", "mouseReleased"]) {
      await send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 }, sessionId);
    }
  };
  await until(() => js(`document.readyState === "complete" && location.href !== "about:blank"`), "the page at " + url);
  return { js, clickAt, sessionId, targetId, close: () => send("Target.closeTarget", { targetId }) };
};
const theButton = `[...document.querySelectorAll("button")].find((b) => b.title === "Fill from PAMv2" || b.textContent.includes("PAMv2"))`;
const hasButton = (t) => t.js(`Boolean(${theButton})`);
const fields = (t) => t.js(`[document.querySelector('input[name="username"]').value, document.querySelector('input[type="password"]').value]`);
// settled waits for the content script to have had its say: it scans at
// document_idle and again 300 ms after any change to the page.
const settled = () => sleep(1500);

await until(() => send("Browser.getVersion").then((v) => v.product), "the browser");
const version = await send("Browser.getVersion");
console.log("browser: " + version.product);
const { id: extensionId } = await send("Extensions.loadUnpacked", { path: resolve(extensionDir) });
console.log("extension loaded: " + extensionId);

// --- the settings page, as a person fills it in ---
const options = await tab(`chrome-extension://${extensionId}/options.html`);
await options.js(`(() => {
  document.getElementById("serverUrl").value = ${JSON.stringify(base)};
  document.getElementById("extensionToken").value = ${JSON.stringify(ext.body.token)};
  document.getElementById("saveConnection").click();
})()`);
await until(() => options.js(`document.getElementById("connectionStatus").textContent === "Saved."`), "the connection to be saved");
for (const [typed, id] of [
  // Typed as a person pastes an address: the scheme, a port and a path are not the site.
  [`https://Mapped.Example.Test:${httpsPort}/login`, cred.id],
  [`http://cleartext.example.test/`, cred.id],
]) {
  await options.js(`(() => {
    document.getElementById("newHost").value = ${JSON.stringify(typed)};
    document.getElementById("newCredId").value = ${JSON.stringify(String(id))};
    document.getElementById("addMapping").click();
  })()`);
  await until(() => options.js(`document.getElementById("newHost").value === ""`), "the mapping to be added");
}
const stored = JSON.parse(await options.js(`chrome.storage.local.get("siteMappings").then((s) => JSON.stringify(s.siteMappings))`));
check(
  Object.keys(stored).length === 2 && stored["mapped.example.test"] === cred.id && stored["http://cleartext.example.test"] === cred.id,
  "the settings page stores each site under its own key, whatever was typed around it",
  JSON.stringify(stored)
);
await options.close();

// --- no button where no credential is mapped ---
for (const [what, url] of [
  ["an unmapped site", site.unmapped + "/login"],
  ["an http page of a site mapped for https", site.mappedOverHTTP + "/login"],
]) {
  const t = await tab(url);
  await settled();
  check(!(await hasButton(t)), what + " shows no button");
  await t.close();
}

// --- a frame is never offered a button ---
for (const [what, url] of [
  ["a mapped site framed by an unmapped page", `${site.unmapped}/framed?src=${encodeURIComponent(site.mapped + "/login")}`],
  ["a mapped site framed by a mapped page", `${site.mapped}/framed?src=${encodeURIComponent(site.mapped + "/login")}`],
]) {
  const t = await tab(url);
  await settled();
  // Look inside the frame from its own document, through its own context.
  const frames = [];
  const onMsg = (m) => {
    if (m.sessionId === t.sessionId && m.method === "Runtime.executionContextCreated") frames.push(m.params.context);
  };
  listeners.push(onMsg);
  await send("Runtime.disable", {}, t.sessionId);
  await send("Runtime.enable", {}, t.sessionId);
  await sleep(300);
  listeners.splice(listeners.indexOf(onMsg), 1);
  const tree = await send("Page.getFrameTree", {}, t.sessionId);
  const inner = tree.frameTree.childFrames?.[0]?.frame;
  if (!inner) die("the page at " + url + " has no frame");
  const ctx = frames.find((c) => c.auxData?.frameId === inner.id && c.auxData?.isDefault);
  if (!ctx) die("no script context for the frame of " + url);
  const r = await send("Runtime.evaluate", { expression: `JSON.stringify([location.href, Boolean(${theButton}), document.querySelectorAll('input[type="password"]').length])`, contextId: ctx.id, returnByValue: true }, t.sessionId);
  const [href, button, passwords] = JSON.parse(r.result.value);
  check(href.startsWith(site.mapped) && passwords === 1 && !button, what + " shows no button in the frame", JSON.stringify([href, button, passwords]));
  await t.close();
}

// --- the mapped site: a script's click, then a person's ---
const t = await tab(site.mapped + "/login");
await until(() => hasButton(t), "the button on the mapped site");
pass("the mapped site, over https, shows the button");
const before = (await reveals()).length;
await t.js(`${theButton}.click()`);
await t.js(`${theButton}.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }))`);
await sleep(1500);
check(JSON.stringify(await fields(t)) === JSON.stringify(["", ""]), "a click made by the page's own script fills nothing", JSON.stringify(await fields(t)));
check((await reveals()).length === before, "a click made by the page's own script reveals nothing");

const box = await t.js(`(() => { const r = ${theButton}.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; })()`);
await t.clickAt(box[0], box[1]);
await until(async () => (await fields(t))[1] !== "", "the form to be filled after a person's click", 10000);
const filled = await fields(t);
check(filled[0] === "svc-intranet" && filled[1] === secret, "a click a person makes fills the username and the vaulted password", JSON.stringify([filled[0], filled[1] === secret]));
const after = await reveals();
check(after.length === before + 1, "that fill is one reveal in the trail", `${after.length - before} reveals`);
check(after.some((e) => e.actor === "dana"), "the reveal is on record as the person's whose extension it is", JSON.stringify(after.map((e) => e.actor)));
await t.close();

// --- a cleartext site fills only because somebody mapped it as http:// on purpose ---
const c = await tab(site.cleartext + "/login");
await until(() => hasButton(c), "the button on a site mapped as http://");
const cbox = await c.js(`(() => { const r = ${theButton}.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; })()`);
await c.clickAt(cbox[0], cbox[1]);
await until(async () => (await fields(c))[1] !== "", "the cleartext form to be filled", 10000);
check((await fields(c))[1] === secret, "a site mapped as http:// on purpose is filled over http");
await c.close();

finished = true;
tls.close();
plain.close();
if (failed) {
  console.error(`${failed} check(s) failed`);
  process.exit(1);
}
console.log("the extension in a real browser: every check passed");
process.exit(0);
