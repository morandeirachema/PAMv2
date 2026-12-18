// A web session to a real console, in a real browser (PAMv2's Phase 30).
// web-session.sh starts Gitea and pam-server; this drives the runner's Chrome
// over its DevTools pipe and checks, against Gitea and the trail:
//   - the link the API mints opens Gitea signed in as the vaulted account,
//     whose password the browser never had;
//   - the browser holds PAMv2's cookie and none of Gitea's;
//   - a page the rules refuse is refused and is on record;
//   - a supervisor's kill ends the session, and the end is on record.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [, , chromeBin, base, apiKey, giteaPassword] = process.argv;
// Where pam-server reaches the console, and where the browser reaches the
// web session listener (web-session.sh's defaults).
const consoleHost = process.env.CONSOLE_HOST || "gitea";
const consolePort = Number(process.env.CONSOLE_PORT || 3000);
const webBase = process.env.WEB_BASE || "https://127.0.0.1:18444";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // the test's own certificates
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const scratch = mkdtempSync(join(tmpdir(), "pam-web-"));
let finished = false;
const children = [];
const cleanup = () => {
  for (const c of children) try { c.kill("SIGKILL"); } catch {}
  try { rmSync(scratch, { recursive: true, force: true }); } catch {}
};
const die = (msg) => { console.error("FAIL: " + msg); cleanup(); process.exit(1); };
const pass = (what) => console.log("PASS: " + what);
const check = (ok, what, detail = "") => (ok ? pass(what) : die(what + (detail ? ": " + detail : "")));
const until = async (fn, what, ms = 20000) => {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    try { if ((last = await fn())) return last; } catch (e) { last = e.message; }
    await sleep(250);
  }
  die("waited for " + what + (last ? " (" + last + ")" : ""));
};
const api = async (method, path, body) => {
  const r = await fetch(base + path, { method, headers: { "X-API-Key": apiKey, "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json;
  try { json = JSON.parse(text); } catch { json = text; }
  return { status: r.status, json };
};
const must = async (method, path, body, want) => {
  const r = await api(method, path, body);
  if (r.status !== want) die(`${method} ${path}: ${r.status} ${JSON.stringify(r.json)}`);
  return r.json;
};
const audit = async () => (await must("GET", "/api/audit?limit=1000", undefined, 200)).map((e) => `${e.action} ${e.detail}`);

const target = await must("POST", "/api/targets", { name: "gitea", host: consoleHost, port: consolePort, os_type: "linux", protocol: "web", web_login: "form:/user/login:user_name:password" }, 201);
await must("POST", "/api/credentials", { target_id: target.id, username: "pamadmin", secret: giteaPassword }, 201);
const link = (await must("POST", "/api/web-token", { target_id: target.id }, 200)).url;
check(link.startsWith(webBase + "/_pam/open?"), "the API minted a link to the web session listener");
check(!link.includes(giteaPassword), "the link holds no password");

const chrome = spawn(chromeBin, [
  "--headless=new", "--remote-debugging-pipe", `--user-data-dir=${join(scratch, "profile")}`,
  "--no-first-run", "--no-default-browser-check", "--disable-gpu",
  ...(process.env.CI || process.platform === "linux" ? ["--no-sandbox"] : []),
  "--ignore-certificate-errors", "about:blank",
], { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
children.push(chrome);
chrome.on("exit", (code) => { if (!finished) die("the browser exited early with " + code); });
let nextId = 0;
const pending = new Map();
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
    }
  }
});
const send = (method, params = {}, sessionId) => new Promise((res, rej) => {
  const id = ++nextId;
  pending.set(id, { res, rej, method });
  chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
});
const { targetId } = await send("Target.createTarget", { url: "about:blank" });
const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
await send("Page.enable", {}, sessionId);
await send("Runtime.enable", {}, sessionId);
await send("Network.enable", {}, sessionId);
const js = async (expression) => {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
  return r.result.value;
};
const open = async (url) => {
  await send("Page.navigate", { url }, sessionId);
  await sleep(300);
  await until(() => js(`document.readyState === "complete" && location.href !== "about:blank"`), "the page at " + url);
  return js("document.body ? document.body.innerText : ''");
};

// The link: Gitea, signed in as the vaulted account.
const dashboard = await open(link);
const where = await js("location.pathname");
check(where !== "/_pam/open" && dashboard.includes("pamadmin") && !/Sign In/i.test(dashboard.slice(0, 200)),
  "the link opens Gitea signed in as pamadmin", `${where}: ${dashboard.slice(0, 300)}`);
// Every cookie the browser holds. Gitea answered signed in, so the browser sent
// pam_web; a list read the moment the page is complete has once come back
// empty, so it is read again until it holds something (or 5 s), then checked.
let cookies = [];
for (const end = Date.now() + 5000; ; await sleep(250)) {
  ({ cookies } = await send("Network.getAllCookies", {}, sessionId));
  if (cookies.length || Date.now() > end) break;
}
const names = cookies.map((c) => c.name);
check(names.length === 1 && names[0] === "pam_web", "the browser holds PAMv2's cookie and none of Gitea's", names.join(",") || "none");
const html = await js("document.documentElement.outerHTML");
check(!html.includes(giteaPassword), "the vaulted password is nowhere in the page");
const explore = await open(webBase + "/explore/repos");
check(/Explore|Repositories/i.test(explore), "another page of Gitea, through the session");

// A page the rules refuse.
const refused = await open(webBase + "/admin");
check(refused.includes("blocked by policy"), "a page the rules refuse is refused", refused.slice(0, 200));
let rows = await audit();
check(rows.some((r) => r.startsWith("web.session.start ") && r.includes("target:gitea") && r.includes("cred_user:pamadmin")), "the session's start is on record");
check(rows.some((r) => r.startsWith("command.blocked ") && r.includes("via:web") && r.includes("GET /admin")), "the refusal is on record");
check(rows.some((r) => r.startsWith("web.request ") && r.includes("GET /explore/repos")), "the pages opened are on record");

// A supervisor ends it.
const live = await must("GET", "/api/sessions", undefined, 200);
const mine = (Array.isArray(live) ? live : live.sessions || []).find((s) => s.protocol === "web");
check(mine, "the session is in the live registry", JSON.stringify(live));
const killed = await api("DELETE", `/api/sessions/${mine.id}`);
check(killed.status === 204 || killed.status === 202, "a supervisor ends the session", String(killed.status));
const after = await open(webBase + "/");
check(/no web session|has ended/.test(after), "after the kill the console is out of reach", after.slice(0, 200));
rows = await audit();
check(rows.some((r) => r.startsWith("web.session.end ") && r.includes("reason:ended-by-a-supervisor")), "the end is on record");

finished = true;
cleanup();
process.exit(0);
