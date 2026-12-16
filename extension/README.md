# PAMv2 Autofill (browser extension)

Fills the username and password of a login form from a credential vaulted in
PAMv2, when you click its button. The password goes from the vault to the form;
you never see it, type it or keep it. It is the server's counterpart of Delinea's Web Password Filler and BeyondTrust's Workforce Passwords.

| | |
|---|---|
| **For** | People who sign in to web consoles with a shared or privileged account kept in PAMv2 |
| **Browsers** | Chromium-based: Chrome, Edge. Firefox is not verified (see [Limits](#limits-you-should-know)) |
| **Server side** | Nothing to install. It uses two routes PAMv2 already has: `POST /api/extension-token` and `POST /api/credentials/{id}/reveal` |
| **Asks the browser for** | `storage`, and access to all sites, which it uses to look for a password field on the sites you map and nothing else |
| **Installed** | Unpacked, from this directory. It is not in a browser store |
| **Status** | Alpha. Its logic is tested under node; the project has not run it in a real browser |

```mermaid
sequenceDiagram
    participant U as You
    participant C as The page (content script)
    participant B as The extension (background)
    participant P as PAMv2
    U->>C: click the PAMv2 button beside the password field
    C->>B: "fill this site"
    B->>B: which credential is this site mapped to?
    B->>P: POST /api/credentials/{id}/reveal, with the extension token
    P->>P: grant and approval checks, then credential.reveal via:extension on the audit trail
    P-->>B: username and password
    B-->>C: username and password
    C->>C: fill the form
```

## What it does, and does not do

- **It reveals through the route the portal uses.** No new way out of the vault
  exists for it. Every fill is a `credential.reveal` on the audit trail, marked
  `via:extension`, under your name.
- **Its token opens one route.** An extension token is refused everywhere except
  that reveal route: it cannot list credentials or targets, connect to anything
  or mint another token, so a copy lifted from the browser is useful for nothing
  else. It carries your own access and no more: every grant, safe membership and
  approval that applies to you revealing a credential applies to it.
- **It fills, and that is all.** It never captures a password you type, never
  writes to PAMv2 and never sends page content anywhere.
- **It cannot browse the vault.** You map one site to one credential id, by
  hand, in its settings. There is no "find the right credential for this site".

## Set it up

1. **Load it.** `chrome://extensions` (or `edge://extensions`) → switch on
   *Developer mode* → *Load unpacked* → choose this `extension/` directory.
2. **Mint a token**, signed in as somebody who holds `reveal_secret`: main menu
   **30** in the portal, or

   ```bash
   curl -H "X-API-Key: $YOUR_TOKEN" -X POST https://pam.example.com/api/extension-token
   # → {"token":"...", "expires_at":"..."}
   ```
3. **Connect it.** Click the toolbar icon to open its settings; enter the PAMv2
   address and paste the token.
4. **Map a site to a credential.** Type the site (`intranet.example.com`) and
   the credential's numeric id, which the portal's credential list shows.
5. **Use it.** On the mapped site a small **🔑 PAMv2** button appears beside
   each password field. Click it.

## When it fills

All four must hold. The first three are decided by the extension's background
script from what the browser says about the page, never by the page.

| Rule | Why |
|---|---|
| The page's site is one you mapped | The page cannot name a credential: the mapping decides, and a page that is not mapped gets nothing |
| The page was loaded over **https** | A network that can answer for a hostname over http must not be handed its password. To allow a cleartext site on purpose, map it as `http://legacy.example.com` |
| It is the page itself, not a frame inside it | A frame is somebody else's content under the page's address |
| **You** clicked the button | The button is part of the page, so the page's scripts can reach it. Only a click the browser saw a person make is answered |

A mapping made for an http site before these rules (a bare hostname) no longer
fills on the http page: add it again with `http://` in front.

## The token

An extension token expires by itself after `PAM_EXTENSION_TOKEN_TTL_HOURS`
(24 hours unless your administrator changed it) and cannot be renewed in place.
When fills start failing with "invalid or has expired", mint a new one and paste
it into settings.

## What it keeps, and where

The PAMv2 address, the token and your site mappings live in the browser's own
storage for this extension (`chrome.storage.local`). Nothing is written
elsewhere and nothing syncs. The password itself is never stored: it is fetched
on each click and put into the form.

## Limits you should know

- **A mapped site's own scripts can read what is filled**, exactly as they can
  read what you type. Map only sites you would type that password into.
- **Run in a real Chrome on every push** since PAMv2's Phase 24
  (`.github/scripts/real-software/extension-chromium.sh`, a step of CI's
  `real-software` job, which also runs on a Mac with Chrome installed): the
  unpacked extension is configured through its settings page and put in front
  of login forms served over https and http, with a `pam-server` behind it. A
  click made by the page's own script fills nothing, an unmapped site and an
  http page of a mapped one show no button, a frame is offered none, and a
  click a person makes fills. Its decisions are also tested under node with a
  stand-in browser (`go test ./internal/web -run TestExtension`). Edge, and
  any other Chromium-based browser, is not run.
- **Firefox is not verified.** The manifest declares a `service_worker`
  background, which is what Chromium runs; expect to adapt the manifest for
  Firefox.
- **One site, one credential.** No sub-paths, no choice between accounts.

More on the server side, including what an administrator can configure, is in
the [administrator guide](../docs/ADMIN-GUIDE.md#browser-extension-password-autofill).

## Files

| File | Purpose |
|---|---|
| `manifest.json` | Manifest V3: permissions and where the scripts run |
| `background.js` | The only script that talks to PAMv2. Decides which credential a page's site is mapped to |
| `content.js` | Runs on pages. Shows the button on a mapped site and fills the form on a person's click |
| `options.html`, `options.js` | Settings: the PAMv2 address, the token, the site mappings |
