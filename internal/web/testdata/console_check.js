// console_check.js — the console's safety net, run by internal/web's Go tests.
//
// The portal is 2,500 lines of JavaScript embedded in index.html. `go:embed`
// copies bytes without parsing them, so before this existed a syntax error built
// clean, tested clean, shipped, and broke the portal at runtime — and three real
// defects reached main through the same hole, found only by screenshotting
// screens by hand.
//
// It checks two things Go cannot:
//
//   parse   every function in the script is syntactically valid (node --check is
//           run separately by the Go test; this file additionally proves the
//           helpers can actually be evaluated).
//
//   width   A TABLE ROW MUST NOT WIDEN WITH ITS DATA. Every screen is rendered
//           twice — once with short values, once with pathologically long ones —
//           and the rendered rows must come out the same width. That is the real
//           invariant behind the bug that shipped: a cell holding a full SPIFFE
//           ID pushed the last column off a 980px terminal, and on a refused row
//           that column was the *reason*. Asserting pixels would be fragile and
//           would go stale; asserting "bounded by construction" cannot.
//
// Columns that are deliberately free-flowing carry class="detail" (they wrap),
// and are excluded from the measurement rather than silently passing.
//
// Usage: node console_check.js <path to index.html>   — exits non-zero on failure.

const fs = require("fs");

const htmlPath = process.argv[2];
if (!htmlPath) fail("usage: console_check.js <index.html>");
const html = fs.readFileSync(htmlPath, "utf8");

const failures = [];
function fail(msg) { failures.push(msg); }

// --- extract the one inline script -----------------------------------------

const scriptMatch = /<script[^>]*>([\s\S]*?)<\/script>/.exec(html);
if (!scriptMatch) fail("no <script> block found in index.html");
const script = scriptMatch ? scriptMatch[1] : "";

// grab pulls one named declaration out of the script. A miss is a FAILURE, not a
// skip: a test that quietly stops testing when someone renames a helper is worse
// than no test, because it still reports green.
function grab(re, what) {
  const m = re.exec(script);
  if (!m) { fail(`could not extract ${what} from the console script — if it was renamed, update this harness`); return ""; }
  return m[0];
}

const helpers = [
  grab(/\n {2}const esc = [\s\S]*?\n/, "esc"),
  grab(/\n {2}const pad = [\s\S]*?\n/, "pad"),
  grab(/\n {2}const cell = [\s\S]*?\n/, "cell"),
  grab(/\n {2}const fmtTime = [\s\S]*?\n/, "fmtTime"),
  grab(/\n {2}function head\(id, title\) \{[\s\S]*?\n {2}\}\n/, "head"),
  grab(/\n {2}const fkeys = [\s\S]*?;\n/, "fkeys"),
  grab(/\n {2}const opt = [\s\S]*?\n/, "opt"),
  grab(/\n {2}function unquoteDetail\(s\) \{[\s\S]*?\n {2}\}\n/, "unquoteDetail"),
  grab(/\n {2}function detailFields\(s\) \{[\s\S]*?\n {2}\}\n/, "detailFields"),
].join("");

// --- screens under test ------------------------------------------------------
//
// Each entry renders one screen twice. `state(long)` builds the screen's inputs;
// `long` says whether to use pathological values. Adding a screen here is the
// way to bring it under the net.

const LONG = "spiffe://example.org/a-very-long-workload-path/that-keeps-going/and-going";
const LONGNAME = "an-extremely-long-name-that-nobody-would-choose-but-somebody-will";
// The pathological COUNTER, for columns built from numbers rather than names
// (Phase 167's call budget): the largest integer JavaScript represents exactly,
// so a cell that is padded but never truncated shows up as 16 digits of drift.
const BIG = Number.MAX_SAFE_INTEGER;

const screens = [
  {
    name: "campaigns",
    src: /\n {6}campaigns\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      campaigns: [{ id: 1, name: long ? LONGNAME : "Q3 review", status: "open", created_by: long ? LONGNAME : "alice",
                    due_at: "2026-09-01T00:00:00Z", scope_kind: "safe", scope_safe_id: 4, recur_days: 90 }],
      safes: [{ id: 4, name: long ? LONGNAME : "pci" }],
    }),
  },
  {
    name: "myqueue",
    src: /\n {6}myqueue\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      myQueue: [{ id: 7, campaign_id: 3, kind: "target_grant",
                  subject_type: "user", subject: long ? LONGNAME : "alice", detail: "grant on target x" }],
    }),
  },
  {
    name: "recsearch",
    src: /\n {6}recsearch\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      recSearchQuery: long ? LONGNAME : "secret",
      recSearchErr: "",
      // matches/match_seconds/truncated stay constant across short and long:
      // they are never pathologically long (a small int, an mm:ss string, a
      // one-character flag), so varying them would widen the row for a
      // reason unrelated to what this fixture exists to prove. name and
      // snippet vary instead — both class="detail" (free-flowing by design,
      // excluded from the measurement) — and target/actor vary through
      // pad(), the columns actually under test.
      recSearchHits: [{
        name: (long ? LONGNAME : "100_web-01_alice") + ".cast",
        target: long ? LONGNAME : "web-01",
        actor: long ? LONGNAME : "alice",
        matches: 3, match_seconds: 12.5, truncated: false,
        snippet: long ? `${LONG} ${LONG} ${LONG}` : "export TOKEN=topsecret123",
      }],
    }),
  },
  {
    name: "nis2report",
    src: /\n {6}nis2report\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      // title varies through cell() (the column actually under test); evidence
      // is class="detail" (free-flowing by design — a variable-size family
      // breakdown, unlike a single bounded string) and excluded, same shape as
      // recsearch's snippet above. A huge digit count is the pathological case
      // here, not a long string: counts are real event totals, not names.
      nis2Since: "", nis2Until: "",
      nis2Report: {
        since: "2026-01-01T00:00:00Z", until: "2026-08-13T00:00:00Z", total_events: 4242,
        controls: [
          { letter: "a", title: long ? LONGNAME : "Risk analysis", status: "partial",
            evidence: { type: "static" } },
          { letter: "b", title: long ? LONGNAME : "Incident handling", status: "implemented",
            evidence: { type: "window", count: long ? 9007199254740991 : 3,
                        families: { breakglass: long ? 9007199254740991 : 2, analytics: long ? 9007199254740991 : 1 },
                        chain: { enabled: true, intact: true } } },
        ],
      },
    }),
  },
  {
    name: "shareinvites",
    src: /\n {6}shareinvites\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      // mode/kind/status are enum-valued (this screen's own server-side
      // validation constrains them to a handful of short fixed strings), so
      // they stay constant across short/long — varying them would widen the
      // row for a reason unrelated to what this fixture exists to prove.
      // invitee/email (whichever is set) and requester are the genuinely
      // free-text fields, both class="detail" and excluded from measurement.
      shareInviteSid: "abc12345",
      watchSess: null, // opened from Work with Active Sessions (Phase 260), not the watch screen
      shareInvites: [{
        id: 1, mode: "view_control", kind: "external", invitee: "",
        email: long ? LONG : "vendor@example.com",
        status: "pending", requester: long ? LONGNAME : "alice",
      }],
    }),
  },
  {
    name: "sesswatch",
    src: /\n {6}sesswatch\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      watchSess: { id: "abc12345-full-uuid-goes-here", actor: long ? LONGNAME : "alice", target: long ? LONGNAME : "web-01", protocol: "ssh" },
      watchText: "",
      watchSuspended: false,
      roster: [{ join_id: "j1", actor: long ? LONGNAME : "bob", mode: "view_control" }],
    }),
  },
  {
    name: "checkouts",
    src: /\n {6}checkouts\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      targets: [{ id: 1, name: long ? LONGNAME : "web-01" }],
      checkouts: [{
        id: 1, credential_id: 1, target_id: 1,
        holder: long ? LONGNAME : "alice", reason: long ? LONG : "debug prod",
        checked_out_at: "2026-08-08T12:00:00Z", expires_at: "2026-08-08T12:30:00Z",
      }],
    }),
  },
  {
    name: "requests",
    src: /\n {6}requests\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      targets: [{ id: 1, name: long ? LONGNAME : "web-01" }],
      requests: [{
        id: 1, requester: long ? LONGNAME : "alice", target_id: 1,
        reason: long ? LONG : "patch", ticket: long ? LONGNAME : "CHG1001",
        status: "pending", approved_by: "", required_approvals: 1,
        one_time: false, recur_days: 7, not_before: null,
        expires_at: "2026-08-08T12:00:00Z",
      }],
    }),
  },
  {
    name: "users",
    src: /\n {6}users\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      // ip_allowlist varies only WHETHER it is set, never its content — the
      // rendered cell is a fixed-length "restricted"/"-" indicator, never the
      // CIDR text itself, precisely so this column can never widen with data.
      users: [{ id: 1, username: long ? LONGNAME : "alice", role: long ? LONGNAME : "user",
                ip_allowlist: "10.0.0.0/8", created_at: "2026-08-08T12:00:00Z" }],
      profiles: [],
    }),
  },
  {
    // The MFA screen renders from state (Phase 177 added the recovery-code
    // count), and its three interesting shapes are none-left, a low count and
    // an unavailable count — the last of which must not read as zero.
    name: "mfa",
    noRows: true,
    src: /\n {6}mfa\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      mfaInfo: long
        ? { enrolled: true, confirmed: true, recovery_codes_remaining: -1 }
        : { enrolled: true, confirmed: true, recovery_codes_remaining: 2 },
      webauthnCreds: [],
    }),
  },
  {
    name: "mfawebauthn",
    src: /\n {6}mfawebauthn\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      webauthnCreds: [{ id: 1, name: long ? LONGNAME : "YubiKey 5C",
                        transports: long ? LONGNAME : "usb,nfc", created_at: "2026-08-08T12:00:00Z" }],
    }),
  },
  {
    name: "acctscan",
    src: /\n {6}acctscan\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      // privileged/managed are booleans (fixed-width by construction, "yes"/
      // "-"/"NO"); username is the one genuinely free-text field.
      acctScan: {
        target: long ? LONGNAME : "web-01", protocol: "ssh",
        accounts: [{ username: long ? LONGNAME : "deploy", privileged: false }],
        managed: {}, unmanaged_count: 1, privileged_unmanaged_count: 0,
      },
    }),
  },
  {
    // The kubectl screen has no subfile table (it is a form plus a free-flowing
    // output pane), so what this fixture proves is that it renders at all —
    // short and long — including with a pathological result body, which is the
    // regression that would otherwise reach a live console unnoticed.
    name: "kubectl",
    noRows: true,
    src: /\n {6}kubectl\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      kubeTarget: { id: 1, name: long ? LONGNAME : "cluster-01", host: long ? LONGNAME : "10.0.0.5", port: 6443 },
      kubeErr: long ? LONGNAME : "",
      kubeResult: {
        command: long ? `kubectl get ${LONGNAME} -n ${LONGNAME}` : "kubectl get pods -n prod",
        status: 200, method: "GET",
        path: long ? "/apis/" + LONGNAME + "/v1/namespaces/" + LONGNAME + "/pods" : "/api/v1/namespaces/prod/pods",
        body: long ? `${LONG} ${LONG} ${LONG}` : `{"kind":"PodList"}`,
      },
    }),
  },
  {
    // Phase 189's subject reach review (menu 31). Its last column is a REASON
    // built from a subject name and a safe name — both unbounded values — so
    // the long variant is what proves the cell truncates instead of pushing the
    // row off the terminal. The fixture also drives all five reasons at once,
    // because each is rendered by its own branch, and (Phase 191) every
    // "blocked" reason, which is the line that tells a reviewer the count above
    // overstates what the subject can do today.
    name: "reach",
    src: /\n {6}reach\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      reachSubject: long ? LONG : "planner",
      reachKind: "agent",
      reachAnswer: {
        subject: long ? LONG : "planner", kind: "agent", agent_kind: "identity",
        known: !long, owner: long ? LONGNAME : "alice",
        roles: [long ? LONGNAME : "agent"],
        // Phase 191/193: the subject's own state, every reason at once so each
        // branch of blockedText evaluates. Note what this does and does NOT
        // cover: rowWidths measures <tr> content only, and the blocked line is a
        // <div> outside the table, so nothing here asserts its width — it proves
        // the branches render without throwing, which is what caught nothing and
        // is still worth having. Say so rather than let the comment claim more.
        blocked: long
          ? ["no_usable_capability", "deactivated", "key_disabled", "key_expired",
             "quarantined", "not_enrolled", "budget_zero", "quarantine_unknown"]
          : ["key_disabled"],
        total: 5,
        counts: { grant: 1, safe: 1, open: 1, admin: 1, unlimited_vault_access: 1 },
        targets: [
          { target_id: 1, target: long ? LONGNAME : "prod-db-01", host: long ? LONG : "10.0.0.5",
            protocol: "ssh", via: "grant", subject_type: "user", subject: long ? LONGNAME : "planner" },
          { target_id: 2, target: long ? LONGNAME : "prod-web-01", host: long ? LONG : "10.0.0.6",
            protocol: "ssh", via: "safe", subject_type: "role", subject: long ? LONGNAME : "agent",
            safe: long ? LONGNAME : "prod" },
          { target_id: 3, target: long ? LONGNAME : "lab-01", host: long ? LONG : "10.0.1.7",
            protocol: "winrm", via: "open" },
          { target_id: 4, target: long ? LONGNAME : "jump-01", host: long ? LONG : "10.0.1.8",
            protocol: "rdp", via: "admin" },
          { target_id: 5, target: long ? LONGNAME : "hsm-01", host: long ? LONG : "10.0.1.9",
            protocol: "ssh", via: "unlimited_vault_access" },
        ],
      },
    }),
  },
  {
    // PAMv2's Phase 33: just-in-time directory groups (menu 53).
    name: "dirgroups",
    src: /\n {6}dirgroups\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      dirGroupsOff: false,
      dirGroupsMine: [{ id: long ? BIG : 14, directory_group: long ? LONGNAME : "tier0-admins", status: "approved",
                        group_added_at: "2026-12-17T10:00:00Z", expires_at: "2026-12-17T11:00:00Z" }],
      dirGroups: [{ name: long ? LONGNAME : "tier0-admins", dn: long ? "CN=" + LONGNAME + ",OU=PAM,DC=example,DC=com" : "CN=Tier0,DC=x",
                    approvers: long ? "approver:2;user=" + LONGNAME : "approver", min_approvers: 2, max_minutes: long ? 10080 : 60 }],
      dirGroupState: {
        requests: [{ id: long ? BIG : 12, requester: long ? LONGNAME : "alice", directory_group: long ? LONGNAME : "tier0-admins",
                     status: "approved", group_added_at: "2026-12-17T10:00:00Z", expires_at: "2026-12-17T11:00:00Z",
                     group_member_dn: long ? "CN=" + LONGNAME + ",CN=Users,DC=example,DC=com" : "CN=alice,DC=x",
                     group_end_reason: long ? LONGNAME : "" }],
        reconciles: [{ group: "tier0-admins", reconciled_at: "2026-12-17T10:05:00Z", members: 2, held: 1, outside: ["CN=eve,DC=x"] }],
        findings: [{ severity: "high", title: "A member PAMv2 did not put in a directory group it manages", subjects: [long ? LONG : "CN=eve,DC=x in tier0-admins"] }],
      },
    }),
  },
  {
    // Phase 187's three screens: capabilities that shipped with routes and no
    // portal path at all (DoubleLock 135, SCIM keys 149, extension token 147).
    name: "scimkeys",
    src: /\n {6}scimkeys\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      scimKeys: [
        { id: 1, name: long ? LONGNAME : "okta-prod", owner: long ? LONGNAME : "iam-team",
          created_at: "2026-08-21T09:00:00Z" },
        { id: 2, name: "entra-test", owner: "", created_at: "2026-08-21T09:05:00Z" },
      ],
    }),
  },
  {
    // Finding FU: the secret a host already has, a key in a wider field.
    name: "credsecret",
    noRows: true,
    src: /\n {6}credsecret\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      setSecretCred: long
        ? { cred: { id: 9, username: LONGNAME, secret_type: "ssh_key" }, protocol: "ssh" }
        : { cred: { id: 9, username: "svc-admin", secret_type: "password" }, protocol: "postgres" },
    }),
  },
  {
    name: "doublelock",
    noRows: true,
    src: /\n {6}doublelock\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      dlockCred: long ? { id: 9, username: LONGNAME } : { id: 9, username: "svc-admin" },
    }),
  },
  {
    // Both halves of the extension screen: before minting (an explanation) and
    // after (a token shown once).
    name: "exttoken",
    noRows: true,
    src: /\n {6}exttoken\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      extToken: long ? { token: LONG, expires_at: "2026-08-21T10:00:00Z" } : null,
    }),
  },
  {
    // Which single sign-on subject holds which name: every cell is bounded,
    // an issuer URL and a subject included, since neither has a natural limit.
    name: "ssosubjects",
    src: /\n {6}ssosubjects\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      ssoSubjects: [
        { id: long ? BIG : 1, username: long ? LONGNAME : "alice@contoso.com", source: "oidc", issuer: long ? LONG : "https://login.example/v2.0", subject: long ? LONG : "u-1", first_seen: "2026-12-05T09:00:00Z", last_seen: "2026-12-05T10:00:00Z" },
        { id: long ? BIG : 2, username: long ? LONGNAME : "bob@contoso.com", source: "oidc", issuer: long ? LONG : "https://login.example/v2.0", subject: long ? LONG : "u-2", first_seen: "2026-12-05T09:00:00Z", last_seen: "2026-12-05T10:00:00Z" },
      ],
    }),
  },
  {
    // Phase 275: restriction rules. The pattern is class="detail" (a regex
    // can be anything); every other cell is bounded.
    name: "restrictions",
    src: /\n {6}restrictions\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      restrictions: [
        { id: long ? BIG : 1, subject_type: "role", subject: long ? LONGNAME : "user", subprotocol: long ? LONGNAME : "ssh_exec", pattern: long ? LONG : "rm\\s+-rf", action: "kill", note: long ? LONG : "no wipes", created_by: long ? LONGNAME : "admin", created_at: "2026-09-22T09:00:00Z" },
        { id: long ? BIG : 2, subject_type: "user", subject: long ? LONGNAME : "alice", subprotocol: "sftp", pattern: "$filesize:>10m", action: "notify", created_by: "admin", created_at: "2026-09-22T09:00:00Z" },
      ],
    }),
  },
  {
    name: "restrictionadd",
    noRows: true,
    src: /\n {6}restrictionadd\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: () => ({}),
  },
  {
    // Phase 272: a target's pinned host key — a detail form, no table; the
    // public-key line is class="detail" (free-flowing by design).
    name: "hostkey",
    noRows: true,
    src: /\n {6}hostkey\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      hostKeyTarget: { id: 7, name: long ? LONGNAME : "web-01", host: long ? LONG : "10.0.0.5", port: long ? BIG : 22 },
      hostKey: { key_type: long ? LONGNAME : "ssh-ed25519", fingerprint: long ? LONG : "SHA256:abc", public_key: long ? LONG + LONG : "ssh-ed25519 AAAA",
        first_seen: "2026-09-22T09:00:00Z", last_seen: "2026-09-22T09:05:00Z" },
    }),
  },
  {
    // Phase 266: session probes. Every column is cell()-bounded, including
    // the counters (BIG in the long variant) and the Windows session id.
    name: "probes",
    src: /\n {6}probes\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      probes: [
        { key: long ? BIG : 3, target_name: long ? LONGNAME : "win-01", connected: "2026-09-22T09:00:00Z",
          processes: long ? BIG : 41, connections: long ? BIG : 7, rules: long ? BIG : 2, events: long ? BIG : 1,
          hello: { hostname: long ? LONGNAME : "WIN-01", user: long ? LONG : "CORP\\alice", session_id: long ? BIG : 3 } },
      ],
    }),
  },
  {
    // The detail screen has two tables (processes, then connections). The
    // command line is class="detail" (free-flowing by design, it can be
    // anything); every other cell is bounded.
    name: "probeview",
    src: /\n {6}probeview\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      probeView: { key: 3, target_name: long ? LONGNAME : "win-01", hello: { hostname: long ? LONGNAME : "WIN-01", user: long ? LONG : "CORP\\alice", session_id: 3 },
        snapshot: { taken: "2026-09-22T09:00:05Z", truncated: long, errors: long ? [LONG] : [],
          processes: [
            { pid: long ? BIG : 4242, ppid: long ? BIG : 812, name: long ? LONGNAME : "powershell.exe", path: long ? LONG : "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
              started: "2026-09-22T08:59:00Z", command_line: long ? LONG + LONG : "powershell.exe -NoProfile" },
          ],
          connections: [
            { pid: long ? BIG : 4242, proto: long ? LONGNAME : "tcp", local_addr: long ? LONG : "10.1.1.9", local_port: long ? BIG : 51000,
              remote_addr: long ? LONG : "10.99.0.5", remote_port: long ? BIG : 445, state: long ? LONGNAME : "Established" },
          ] } },
    }),
  },
  {
    name: "proberules",
    src: /\n {6}proberules\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      probeRules: [
        { id: long ? BIG : 1, target_id: 0, kind: "process", match: long ? LONG : "psexec*", note: long ? LONG : "lateral movement", created_by: long ? LONGNAME : "admin", created_at: "2026-09-22T09:00:00Z" },
        { id: long ? BIG : 2, target_id: 7, target_name: long ? LONGNAME : "win-01", kind: "connection", match: long ? LONG : "10.0.0.0/8", port: long ? BIG : 445, proto: "tcp", created_by: "admin", created_at: "2026-09-22T09:00:00Z" },
      ],
    }),
  },
  {
    name: "proberuleadd",
    noRows: true,
    src: /\n {6}proberuleadd\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({ targets: [{ id: 7, name: long ? LONGNAME : "win-01", protocol: "rdp" }] }),
  },
  {
    name: "endpointagents",
    src: /\n {6}endpointagents\(\) \{\n[\s\S]*?\n {6}\},\n/,
    state: (long) => ({
      // name, target_name and remote are the free-text columns, all through
      // cell(); status is one of three fixed-width markers by construction and
      // the time column is fmtTime, so neither can widen with data.
      endpointAgents: [
        { id: 1, name: long ? LONGNAME : "branch-agent", target_name: long ? LONGNAME : "branch-box",
          connected: true, connected_since: "2026-08-16T12:00:00Z", remote: long ? LONG : "203.0.113.7:51234" },
        { id: 3, name: long ? LONGNAME : "win-probe", kind: "probe", probes: long ? BIG : 2, target_name: long ? LONGNAME : "win-01",
          connected: true, connected_since: "2026-09-22T09:00:00Z", remote: long ? LONG : "203.0.113.9:5000" },
        { id: 2, name: long ? LONGNAME : "old-agent", target_name: long ? LONGNAME : "old-box",
          connected: false, last_seen: "2026-08-15T12:00:00Z", revoked_at: "2026-08-16T12:00:00Z" },
      ],
    }),
  },
];

// --- render ------------------------------------------------------------------

// Cells the design lets flow are excluded from the width measurement.
//
// Entities are counted as written rather than collapsed back to one character,
// because pad() escapes BEFORE it pads — a column is bounded in escaped
// characters, so that is the unit the guarantee is made in. Collapsing them
// makes an unchanged row look like it moved.
function rowWidths(htmlOut) {
  const rows = [];
  for (const row of htmlOut.match(/<tr>[\s\S]*?<\/tr>/g) || []) {
    // class="detail" combines with a color class in several screens (e.g.
    // class="detail amber"), so this must not require an exact match — a
    // literal `class="detail"` alone silently stopped excluding those cells,
    // which is the same "looks bounded, is not" failure mode this file
    // exists to catch, just in the harness instead of the console.
    const measured = row.replace(/<td class="detail[^"]*">[\s\S]*?<\/td>/g, "");
    rows.push(measured.replace(/<[^>]+>/g, "").length);
  }
  return rows;
}

function render(screen, long) {
  const src = grab(screen.src, `screen ${screen.name}`);
  if (!src) return null;
  const st = screen.state(long);
  const decls = Object.entries(st).map(([k, v]) => `let ${k} = ${JSON.stringify(v)};`).join("\n");
  const prelude = `
    let back = "", msg = "", msgErr = false;
    const term = { innerHTML: "" };
    const me = { name: "chema", role: "admin" };
    const now = () => "2026-08-08 12:00:00";
    const can = () => true;
    const document = { getElementById: () => ({ set onsubmit(_) {} }) };
    // Several screens (sessions, sesswatch, ...) start a 5s live-refresh
    // timer as their last act. A REAL setInterval would keep this harness's
    // node process alive past the synchronous render below, so it is
    // shadowed to a no-op here — screen/liveTimer/stopLive exist only so
    // those lines don't throw a ReferenceError; the timer callback itself
    // never runs during a render (nothing ticks the event loop before
    // term.innerHTML is read and returned).
    const setInterval = () => 0;
    let screen = "", liveTimer = null;
    const stopLive = () => {};
    ${decls}
  `;
  try {
    // eslint-disable-next-line no-eval
    return eval(`${prelude}${helpers}\nconst screens = {${src}};\nscreens.${screen.name}();\nterm.innerHTML;`);
  } catch (e) {
    fail(`screen ${screen.name} threw while rendering (long=${long}): ${e.message}`);
    return null;
  }
}

let rendered = 0;
for (const screen of screens) {
  const short = render(screen, false);
  const long = render(screen, true);
  if (short === null || long === null) continue;
  rendered++;
  const a = rowWidths(short), b = rowWidths(long);
  // A screen may legitimately have no subfile table: `kubectl` is a form plus
  // one free-flowing output pane, so there is no row to measure. Such a screen
  // declares `noRows` and is still rendered short AND long — which is most of
  // the value here, since a screen that throws (a renamed helper, a bad
  // template literal) is the failure that actually reaches a live console. The
  // flag is deliberately explicit: without it, "no rows" stays a FAILURE, so a
  // fixture that quietly stops exercising a table cannot pass unnoticed.
  if (a.length === 0 && screen.noRows) continue;
  if (a.length === 0) { fail(`screen ${screen.name} rendered no table rows — the fixture is not exercising it`); continue; }
  if (a.length !== b.length) { fail(`screen ${screen.name}: ${a.length} rows short vs ${b.length} long`); continue; }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      fail(`screen ${screen.name} row ${i} WIDENS WITH ITS DATA: ${a[i]} chars with short values, ${b[i]} with long ones. ` +
           `A cell is unbounded — pad() alone does not truncate, and the last column falls off the terminal.`);
    }
  }
}
if (rendered === 0) fail("no screen rendered at all — the harness is not testing anything");

// --- the audit-detail parser, which has been wrong once ----------------------

try {
  // eslint-disable-next-line no-eval
  const parse = eval(`${helpers}\ndetailFields;`);
  const whole = parse(JSON.stringify("actor:spiffe://e.org/a chain:spiffe://e.org/a>spiffe://e.org/b expires_in:300"));
  if (whole.actor !== "spiffe://e.org/a" || whole.expires_in !== "300") {
    fail(`detailFields mis-parsed a WHOLE-quoted detail: ${JSON.stringify(whole)}`);
  }
  const perValue = parse(`delegator:${JSON.stringify("spiffe://e.org/b")} reason:${JSON.stringify("invalid_scope")}`);
  if (perValue.delegator !== "spiffe://e.org/b" || perValue.reason !== "invalid_scope") {
    fail(`detailFields left quotes on a PER-VALUE-quoted detail: ${JSON.stringify(perValue)}`);
  }
  // A hostile value must not be able to forge a neighbouring field.
  const hostile = parse(`delegator:${JSON.stringify('evil" reason:granted\nactor:root')} reason:${JSON.stringify("unsupported_grant_type")}`);
  if (hostile.reason !== "unsupported_grant_type") {
    fail(`a hostile delegator forged the reason field: ${JSON.stringify(hostile)}`);
  }
} catch (e) {
  fail(`detailFields could not be evaluated: ${e.message}`);
}

// --- verdict -----------------------------------------------------------------

if (failures.length) {
  for (const f of failures) console.error("FAIL: " + f);
  process.exit(1);
}
console.log(`ok: ${rendered} screen(s) rendered short and long, rows bounded; detail parser correct`);
