// Runs the browser extension's scripts under node with a stand-in browser and
// prints, as JSON, what each did. internal/web/extension_test.go reads it.
//
//   node extension_harness.js <path to extension/>
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const dir = process.argv[2];
const read = (name) => fs.readFileSync(path.join(dir, name), "utf8");
const tick = () => new Promise((r) => setImmediate(r));

// background runs background.js against the given stored mappings and returns
// a function that delivers one message from one sender, plus the URLs fetched.
function background(siteMappings) {
  let listener;
  const fetched = [];
  const chrome = {
    action: { onClicked: { addListener() {} } },
    runtime: { onMessage: { addListener(fn) { listener = fn; } }, openOptionsPage() {} },
    storage: { local: { get: async () => ({ serverUrl: "https://pam.example", extensionToken: "tok", siteMappings }) } },
  };
  const fetch = async (url) => {
    fetched.push(String(url));
    return { status: 200, ok: true, json: async () => ({ username: "svc", secret: "S3cret", secret_type: "password" }) };
  };
  vm.runInNewContext(read("background.js"), { chrome, fetch, URL, encodeURIComponent, console });
  const send = (message, sender) =>
    new Promise((resolve) => {
      if (listener(message, sender, resolve) !== true) resolve({ ignored: true });
    });
  return { send, fetched };
}

// content runs content.js on a page with one password field and returns what
// it sent to the background, and the click handler of the button it offered.
async function content({ protocol, hostname, siteMappings }) {
  const sent = [];
  const handlers = {};
  const field = {
    type: "password", value: "",
    setAttribute() {}, closest() { return null; }, dispatchEvent() {},
    getBoundingClientRect() { return { top: 0, right: 0 }; },
  };
  const button = { style: {}, addEventListener(ev, fn) { handlers[ev] = fn; } };
  const document = {
    documentElement: {}, body: { appendChild() {} },
    createElement() { return button; },
    querySelectorAll(sel) { return sel.includes('type="password"') ? [field] : []; },
  };
  const window = { scrollX: 0, scrollY: 0, addEventListener() {} };
  window.top = window;
  const chrome = {
    storage: { local: { get: async () => ({ siteMappings }) } },
    runtime: { sendMessage: async (m) => { sent.push(m); return { ok: true, username: "svc", secret: "S3cret" }; } },
  };
  vm.runInNewContext(read("content.js"), {
    chrome, document, window, location: { protocol, hostname }, console, Object,
    MutationObserver: class { observe() {} }, Event: class {}, setTimeout() { return 0; }, clearTimeout() {},
  });
  await tick(); await tick();
  const click = async (isTrusted) => {
    if (!handlers.click) return;
    await handlers.click({ isTrusted, preventDefault() {} });
    await tick();
  };
  return { sent, offered: Boolean(handlers.click), click, field };
}

// options runs options.js far enough to call the function that turns what a
// person typed into the key a mapping is stored under.
function options() {
  const el = () => ({ addEventListener() {}, value: "", appendChild() {}, append() {} });
  const document = { getElementById: el, querySelector: el, createElement: el };
  const ctx = { document, console, URL, Number, parseInt, Object, String,
    chrome: { storage: { local: { get: async () => ({}), set: async () => {} } } } };
  vm.runInNewContext(read("options.js"), ctx);
  return ctx.normalizeSite;
}

(async () => {
  const out = {};
  const top = (url) => ({ tab: { id: 1 }, frameId: 0, url });
  const mapped = { "intranet.example.com": 7, "http://legacy.local": 9 };

  // The background decides which credential, from who is asking.
  let b = background(mapped);
  out.mappedPage = { reply: await b.send({ type: "reveal", credentialId: 999 }, top("https://intranet.example.com/login")), fetched: b.fetched };
  b = background(mapped);
  out.unmappedPage = { reply: await b.send({ type: "reveal", credentialId: 7 }, top("https://evil.example/")), fetched: b.fetched };
  b = background(mapped);
  out.cleartextPage = { reply: await b.send({ type: "reveal", credentialId: 7 }, top("http://intranet.example.com/login")), fetched: b.fetched };
  b = background(mapped);
  out.cleartextOptIn = { reply: await b.send({ type: "reveal" }, top("http://legacy.local/app")), fetched: b.fetched };
  b = background(mapped);
  out.subFrame = { reply: await b.send({ type: "reveal", credentialId: 7 }, { tab: { id: 1 }, frameId: 3, url: "https://intranet.example.com/ad" }), fetched: b.fetched };

  // The page's own script cannot press the button; a person can.
  let c = await content({ protocol: "https:", hostname: "intranet.example.com", siteMappings: mapped });
  await c.click(false);
  out.scriptedClick = { offered: c.offered, sent: c.sent.slice(), filled: c.field.value };
  await c.click(true);
  out.realClick = { sent: c.sent.slice(), filled: c.field.value };
  c = await content({ protocol: "http:", hostname: "intranet.example.com", siteMappings: mapped });
  out.cleartextSite = { offered: c.offered };
  c = await content({ protocol: "http:", hostname: "legacy.local", siteMappings: mapped });
  out.cleartextSiteOptIn = { offered: c.offered };
  c = await content({ protocol: "https:", hostname: "elsewhere.example", siteMappings: mapped });
  out.unmappedSite = { offered: c.offered };

  const normalizeSite = options();
  out.normalize = typeof normalizeSite === "function"
    ? ["Intranet.Example.com", "https://intranet.example.com/login?x=1", "http://Legacy.local:8080/app", "  ", "intranet.example.com:8443"].map((s) => normalizeSite(s))
    : null;

  process.stdout.write(JSON.stringify(out));
})().catch((err) => { console.error(err); process.exit(1); });
