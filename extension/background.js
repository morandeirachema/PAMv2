// background.js — the only place this extension talks to a PAMv1 server.
// The extension token and server URL live in chrome.storage.local; nothing
// here persists in memory between events, since an MV3 service worker can be
// killed and restarted at any time between them.

// Clicking the toolbar icon opens the options page — there is no popup UI.
chrome.action.onClicked.addListener(() => {
  chrome.runtime.openOptionsPage();
});

// A page asks for "the credential of this site" and nothing more. WHICH
// credential that is is decided here, from the browser's own account of who is
// asking (sender), never from the message: the message is written by a script
// that runs inside the page's process. Until the 2026-12 review the message
// named the credential id and this listener revealed whatever it named, to any
// page the content script ran on.
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type !== "reveal") {
    return false; // not ours; let another listener (if any) handle it
  }
  credentialIdFor(sender)
    .then((credentialId) => revealCredential(credentialId))
    .then((result) => sendResponse({ ok: true, ...result }))
    .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
  return true; // keep the message channel open for the async response above
});

// siteKey is the key a page's mapping is stored under: its hostname when it
// was loaded over https, "http://<hostname>" when it was loaded in cleartext,
// and null for anything else (a file, an extension page). So a credential
// mapped to a site is offered to that site over https only, and a cleartext
// site gets one only when somebody mapped it as http:// on purpose: a network
// that can answer for a hostname over http must not be handed its password.
// content.js holds the same rule, for deciding whether to show the button.
function siteKey(protocol, hostname) {
  const host = String(hostname || "").toLowerCase();
  if (!host) {
    return null;
  }
  if (protocol === "https:") {
    return host;
  }
  if (protocol === "http:") {
    return "http://" + host;
  }
  return null;
}

// credentialIdFor answers which credential the sender's site is mapped to, or
// throws. Only a tab's top frame may ask: a frame inside a page is somebody
// else's content under the page's address bar.
async function credentialIdFor(sender) {
  if (!sender?.tab || sender.frameId !== 0) {
    throw new Error("Only a page's own top frame can be filled.");
  }
  let page;
  try {
    page = new URL(sender.url);
  } catch {
    throw new Error("The page asking has no address.");
  }
  const key = siteKey(page.protocol, page.hostname);
  const { siteMappings } = await chrome.storage.local.get("siteMappings");
  const credentialId = key ? (siteMappings || {})[key] : null;
  if (!credentialId) {
    throw new Error("No credential is mapped to this site — add it in the extension's settings.");
  }
  return credentialId;
}

// revealCredential calls the existing, already-audited
// POST /api/credentials/{id}/reveal — the extension holds a narrowly-scoped
// token (Phase 147) that this is the ONLY route it can reach; every other
// call with it is refused by the server, so a bug here cannot be leveraged
// into anything broader than what this one route already allows.
async function revealCredential(credentialId) {
  const { serverUrl, extensionToken } = await chrome.storage.local.get(["serverUrl", "extensionToken"]);
  if (!serverUrl || !extensionToken) {
    throw new Error("PAMv2 Autofill is not configured yet — open the extension's settings page.");
  }
  const url = new URL(`/api/credentials/${encodeURIComponent(credentialId)}/reveal`, serverUrl);
  const resp = await fetch(url, {
    method: "POST",
    headers: { "X-API-Key": extensionToken },
  });
  if (resp.status === 403) {
    throw new Error("This token cannot reveal that credential — check the credential ID and your access grant.");
  }
  if (resp.status === 401) {
    throw new Error("This token is invalid or has expired — mint a new one from the PAMv2 portal.");
  }
  if (!resp.ok) {
    throw new Error(`PAMv2 returned ${resp.status}`);
  }
  const body = await resp.json();
  if (body.secret_type && body.secret_type !== "password") {
    throw new Error(`Credential ${credentialId} holds a ${body.secret_type}, not a password — nothing to autofill.`);
  }
  return { username: body.username, secret: body.secret };
}
