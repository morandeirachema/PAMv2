package redact

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuiltinPatterns(t *testing.T) {
	cases := []struct {
		name     string
		in, want string
	}{
		{"private_key", "k:\n-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\nabc\n-----END RSA PRIVATE KEY-----\nrest", "k:\n[REDACTED:private_key]\nrest"},
		{"aws_access_key", "id AKIAIOSFODNN7EXAMPLE ok", "id [REDACTED:aws_access_key] ok"},
		{"aws_secret", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret_access_key = [REDACTED:aws_secret]"},
		{"github_token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789 x", "[REDACTED:github_token] x"},
		{"github_pat", "github_pat_11ABCDEFG0123456789abcdefghijklmnop", "[REDACTED:github_token]"},
		{"slack_token", "xoxb-1234567890-abcdef", "[REDACTED:slack_token]"},
		{"jwt", "bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "bearer [REDACTED:jwt]"},
		{"assignment", "PASSWORD=hunter22\npasswd: s3cret\n\"api_key\": \"abc123\"", "PASSWORD=[REDACTED:assignment]\npasswd: [REDACTED:assignment]\n\"api_key\": \"[REDACTED:assignment]\""},
		{"url_userinfo", "postgres://pam:pamtestpw@db:5432/x", "postgres://pam:[REDACTED:url_userinfo]@db:5432/x"},
	}
	for _, c := range cases {
		got, n := Builtin().ScrubString(c.in, nil)
		if got != c.want || n == 0 {
			t.Errorf("%s: got %q (%d)", c.name, got, n)
		}
	}
	negatives := []string{
		"ran: uptime\n", "kind=password", "password: ", "AKIA_TOO_SHORT", "ghp_short", "eyJonly.one", "http://host:8080/path",
		`{"username":"root","kind":"password"}`, "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
	}
	for _, s := range negatives {
		if got, n := Builtin().ScrubString(s, nil); n != 0 || got != s {
			t.Errorf("false positive on %q: %q (%d)", s, got, n)
		}
	}
	if Builtin().Len() != len(builtin) || (*Set)(nil).Len() != len(builtin) {
		t.Fatal("Len")
	}
}

func TestExactLongestFirstAndOnce(t *testing.T) {
	short, long := "abcdefghij", "abcdefghijklmnop"
	got, n := Exact("x "+long+" y "+short+" z", []string{short, long, "tiny", short})
	if got != "x "+Token+" y "+Token+" z" || n != 2 {
		t.Fatalf("%q %d", got, n)
	}
	// A credential that is also an assignment value is counted once, as the
	// credential: the pattern pass skips what is already redacted.
	got, n = Builtin().ScrubString("password=vaulted-pw", []string{"vaulted-pw"})
	if got != "password="+Token || n != 1 {
		t.Fatalf("%q %d", got, n)
	}
}

func TestScrubKeepsJSONValid(t *testing.T) {
	in := []byte(`{"a":"line1\n password: hunter22 \"q\" \u00e9","n":1.50,"list":["AKIAIOSFODNN7EXAMPLE",{"deep":"ok"}]}`)
	out, n := Builtin().Scrub(in, nil)
	if n != 2 || !json.Valid(out) {
		t.Fatalf("%d %s", n, out)
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil || v["a"] != "line1\n password: [REDACTED:assignment] \"q\" é" || !strings.Contains(string(out), `"n":1.50`) {
		t.Fatalf("%v %s", err, out)
	}
	benign := []byte(`{"output":"ran: uptime\n","exit_code":0}`)
	if out, n := Builtin().Scrub(benign, []string{"vaulted-pw"}); n != 0 || string(out) != string(benign) {
		t.Fatalf("benign changed: %s", out)
	}
	m := map[string]any{"output": "ran: uptime\n", "blocks": []map[string]any{{"text": "secret=hunter22"}}, "tags": []string{"token=abc"}}
	v2, n := Builtin().ScrubValue(m, nil)
	if n != 2 || v2.(map[string]any)["blocks"].([]map[string]any)[0]["text"] != "secret=[REDACTED:assignment]" || m["tags"].([]string)[0] != "token=[REDACTED:assignment]" {
		t.Fatalf("%d %v", n, v2)
	}
}

func TestLoadExtraPatterns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "redact.txt")
	if err := os.WriteFile(path, []byte("# corp secrets\ncorp_id=CORP-[0-9]{6}\n\n\\bsession_[a-f0-9]{12}\\b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil || s.Len() != len(builtin)+2 {
		t.Fatalf("%v %d", err, s.Len())
	}
	got, n := s.ScrubString("CORP-123456 and session_0123456789ab", nil)
	if got != "[REDACTED:corp_id] and [REDACTED:custom]" || n != 2 {
		t.Fatalf("%q %d", got, n)
	}
	for _, bad := range []string{"", "# only a comment\n", "corp=(unclosed\n"} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("%q loaded", bad)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file loaded")
	}
}

func TestWatchReloadsAndKeepsPreviousOnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.txt")
	if err := os.WriteFile(path, []byte("a=AAAA[0-9]+\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed, failed := make(chan *Set, 4), make(chan error, 4)
	go Watch(ctx, path, 20*time.Millisecond, func(s *Set) { changed <- s }, func(err error) { failed <- err })
	time.Sleep(40 * time.Millisecond)
	if err := os.WriteFile(path, []byte("b=BBBB[0-9]+\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-changed:
		if got, _ := s.ScrubString("BBBB1", nil); got != "[REDACTED:b]" {
			t.Fatalf("%q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no reload")
	}
	if err := os.WriteFile(path, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-failed:
	case <-time.After(2 * time.Second):
		t.Fatal("bad file not reported")
	}
}

// Gap G40: db_query's rows are a [][]any, and any other composite shape a tool
// returns (a typed slice, a struct, a named string) is walked too; a value
// with nothing to remove keeps its type.
func TestScrubValueEveryShape(t *testing.T) {
	const pw = "vaulted-db-pw"
	type cell struct{ Note string }
	type named string
	data := map[string]any{
		"rows":    [][]any{{int64(1), pw, "password=hunter2hunter2"}, {int64(2), "plain", nil}},
		"structs": []cell{{Note: "token: " + pw}},
		"named":   named("leaked " + pw),
		"count":   int64(2),
	}
	out, n := Builtin().ScrubValue(data, []string{pw})
	if n != 4 {
		t.Fatalf("redactions = %d, want 4: %v", n, out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), pw) || strings.Contains(string(raw), "hunter2hunter2") || !strings.Contains(string(raw), `"plain"`) {
		t.Fatalf("leaked or mangled: %s", raw)
	}
	// Nothing to remove: the typed value comes back as it went in.
	clean := []cell{{Note: "nothing here"}}
	got, n := Builtin().ScrubValue(clean, []string{pw})
	if n != 0 {
		t.Fatal(n)
	}
	if _, ok := got.([]cell); !ok {
		t.Fatalf("a clean typed value changed type: %T", got)
	}
}
