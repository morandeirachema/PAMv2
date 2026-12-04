package web

import (
	"bytes"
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
