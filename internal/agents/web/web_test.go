package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestHandlerNonce(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "__CSP_NONCE__") {
		t.Fatal("placeholder not rewritten")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	m := regexp.MustCompile(`script-src 'nonce-([^']+)'`).FindStringSubmatch(csp)
	if m == nil || !strings.Contains(body, `nonce="`+m[1]+`"`) {
		t.Fatalf("nonce in header not in body: %s", csp)
	}
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("csp: %s", csp)
	}
	// Two requests, two nonces.
	rec2 := httptest.NewRecorder()
	Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Header().Get("Content-Security-Policy") == csp {
		t.Fatal("nonce reused")
	}
}

// TestConsoleScriptParses extracts the page's inline script and asks node to
// parse it. go:embed copies bytes without reading them, so without this a
// syntax error would compile clean, pass every Go test, and break the console
// at runtime. Skipped when node is absent (right for a laptop; CI has node).
func TestConsoleScriptParses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	start := bytes.Index(indexHTML, []byte("<script nonce=\"__CSP_NONCE__\">"))
	end := bytes.LastIndex(indexHTML, []byte("</script>"))
	if start < 0 || end < start {
		t.Fatal("inline script not found")
	}
	script := indexHTML[start+len("<script nonce=\"__CSP_NONCE__\">") : end]
	path := filepath.Join(t.TempDir(), "console.js")
	if err := os.WriteFile(path, script, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, "--check", path).CombinedOutput()
	if err != nil {
		t.Fatalf("console script does not parse: %v\n%s", err, out)
	}
}

// TestConsoleCallsTheAPIRelatively (gap G65): the console reaches the API
// relative to the page, so it works behind a proxy that serves PAMvMCP under
// a path; no fetch names an absolute path.
func TestConsoleCallsTheAPIRelatively(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	if regexp.MustCompile(`fetch\(\s*['"\x60]/`).MatchString(body) {
		t.Error("a fetch names an absolute path")
	}
	if !strings.Contains(body, `fetch(path.replace(/^\//, ''),`) {
		t.Error("the api helper does not make its path relative")
	}
}

// TestConsoleTakesAHandedKey: the server's console opens this one with a
// person's key in the address's fragment (PAMv2's Phase 4). The console keeps
// it as it keeps a typed key, signs on with it, and wipes it from the address
// at once. The script runs under node against a stand-in page.
func TestConsoleTakesAHandedKey(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	start := bytes.Index(indexHTML, []byte("<script nonce=\"__CSP_NONCE__\">"))
	end := bytes.LastIndex(indexHTML, []byte("</script>"))
	if start < 0 || end < start {
		t.Fatal("inline script not found")
	}
	// Every page object is a stand-in that answers anything with itself;
	// location, history, sessionStorage and fetch are what the test reads.
	prelude := `
const absorb = new Proxy(function () {}, {
  get: (_, p) => p === Symbol.toPrimitive ? () => '' : p === 'then' ? undefined : absorb,
  apply: () => absorb, construct: () => absorb,
});
globalThis.document = absorb; globalThis.window = absorb; globalThis.navigator = absorb;
const store = {};
globalThis.sessionStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; } };
globalThis.localStorage = globalThis.sessionStorage;
globalThis.location = { hash: '#pam_token=handed%2Bkey', pathname: '/console/', search: '' };
let replaced = null;
globalThis.history = { replaceState: (_, __, url) => { replaced = url; } };
const asked = [];
globalThis.fetch = (path, init) => { asked.push(init && init.headers && init.headers['X-API-Key']); return new Promise(() => {}); };
globalThis.setInterval = () => 0; globalThis.setTimeout = () => 0;
process.on('exit', () => console.log(JSON.stringify({ key: store['pam.key'], replaced, asked })));
`
	path := filepath.Join(t.TempDir(), "console.js")
	if err := os.WriteFile(path, append([]byte(prelude), indexHTML[start+len("<script nonce=\"__CSP_NONCE__\">"):end]...), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, path).CombinedOutput()
	if err != nil {
		t.Fatalf("the console script failed under node: %v\n%s", err, out)
	}
	var got struct {
		Key      string   `json:"key"`
		Replaced string   `json:"replaced"`
		Asked    []string `json:"asked"`
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil {
		t.Fatalf("no report: %v\n%s", err, out)
	}
	if got.Key != "handed+key" || got.Replaced != "/console/" || len(got.Asked) == 0 || got.Asked[0] != "handed+key" {
		t.Fatalf("the handed key: kept %q, address left %q, signed on with %v", got.Key, got.Replaced, got.Asked)
	}
}

// TestTheLineageIsTextOnThePage (PAMv2's Phase 36): the lineage screen shows
// names, purposes, subjects and evidence that other people and an identity
// provider wrote. Every one of them is drawn as text: with markup in each
// string of the answer, none reaches the page. The answer is given every part,
// so no part of the screen goes undrawn.
func TestTheLineageIsTextOnThePage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	tag := []byte("<script nonce=\"__CSP_NONCE__\">")
	start, end := bytes.Index(indexHTML, tag), bytes.LastIndex(indexHTML, []byte("</script>"))
	if start < 0 || end < start {
		t.Fatal("inline script not found")
	}
	prelude := `
const absorb = new Proxy(function () {}, { get: (_, p) => p === Symbol.toPrimitive ? () => '' : p === 'then' ? undefined : absorb, set: () => true, apply: () => absorb, construct: () => absorb });
const def = (k, v) => Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
def('document', absorb); def('window', absorb); def('navigator', absorb);
def('sessionStorage', { getItem: () => null, setItem() {}, removeItem() {} }); def('localStorage', sessionStorage);
def('location', { hash: '', pathname: '/', search: '' }); def('history', { replaceState() {} });
def('fetch', () => new Promise(() => {}));
`
	draw := `
let n = 0;
const x = () => '<img id=x' + (++n) + ' src=x>"\'&';
const t = '2026-12-23T10:00:00Z';
const reach = (via, use, more) => ({ id: 1, name: x(), kind: x(), via, subject_type: x(), subject: x(), safe: x(), grants: [{ id: 1, expires_at: t, namespaces: [x()] }, { id: 2 }], credentials: [{ id: 1, account: x(), kind: x(), created_at: t, rotated_at: t, use }], tools: [{ name: x() }], calls: 1, handed_on_calls: 1, ...more });
S.data = { id: 1, l: {
  since: t, until: t,
  agent: { id: 1, name: x(), purpose: x(), kind: x(), environment: x(), status: x(), sign_in: 'token', issuer: x(), subject: x(), actor_issuer: x(), service_account: { namespace: x(), name: x(), discovered: true, workloads: x() }, expires_at: t },
  owner: { name: x(), accountable: false, created_at: t, created_by: x(), first_owner: x(), changes: [{ at: t, by: x(), from: x(), to: x() }] },
  on_behalf_of: { people: [{ user: x(), accounts: [x()], calls: 1, last: t }], delegations: [{ id: 1, role: x(), actor_chain: x(), tools: [x()], user: x(), accounts: [x()], issued_at: t, status: x(), ended_at: t, ended_by: x() }] },
  reach: [reach('grant', 'used', { served: true }), reach('safe', 'unused', { stopped_at: t }), reach('label', x())],
  grants_not_admitting: [{ target: x(), why: x(), grant: { id: 1 } }],
  activity: { calls: 1, privilege: x(), may_call: [x()], uses: [{ tool: x(), target: x(), user: x(), rule: x(), outcome: x(), calls: 1, last: t }] },
  unused: [{ what: x(), id: 1, target: x(), evidence: x() }],
  risk: { level: x(), score: 1, signals: [{ name: x(), count: 1 }] },
  findings: [{ kind: x(), subject: x(), evidence: x(), suggest: x() }],
  not_on_record: [x()] } };
const page = screens.lineage.render.call(screens.lineage);
const shown = new Set(Array.from(page.matchAll(/&lt;img id=x(\d+) /g), m => +m[1]));
console.log(JSON.stringify({ given: n, raw: (page.match(/<img/g) || []).length, missing: Array.from({ length: n }, (_, i) => i + 1).filter(i => !shown.has(i)).length }));
process.exit(0);
`
	path := filepath.Join(t.TempDir(), "lineage.js")
	src := append([]byte(prelude), indexHTML[start+len(tag):end]...)
	if err := os.WriteFile(path, append(src, draw...), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, path).CombinedOutput()
	if err != nil {
		t.Fatalf("the lineage screen did not draw: %v\n%s", err, out)
	}
	var got struct{ Given, Raw, Missing int }
	if err := json.Unmarshal(bytes.TrimSpace(out), &got); err != nil {
		t.Fatalf("no report: %v\n%s", err, out)
	}
	// Two of the three safe names belong to rows a safe did not admit, and are
	// not shown.
	if got.Given < 40 || got.Raw != 0 || got.Missing != 2 {
		t.Fatalf("%d strings given, %d reached the page as markup, %d were not shown", got.Given, got.Raw, got.Missing)
	}
}
