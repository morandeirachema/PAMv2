package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/evidence/evidencetest"
)

// TestVerifyExport drives -verify-export (Phase 43) on files: a pack
// verifies when a key or an archived head anchors it, fails without, fails
// when altered, and checks continuity with -previous; the heads it reads are
// GET /api/audit/head's body or a bare signed head.
func TestVerifyExport(t *testing.T) {
	dir := t.TempDir()
	b := evidencetest.New(t)
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "uptime"})
	from := b.Mark()
	b.Call("bot", "db_query", map[string]any{"target": "billing", "sql": "SELECT 1"})
	head, _ := b.Chain.Head(t.Context())
	b.Rotate()
	mid := b.Mark()
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "df -h"})
	to := b.Mark()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pack := write("pack.json", b.Seal(from, to, nil))
	first := write("first.json", b.Seal(from, mid, nil))
	second := write("second.json", b.Seal(mid, to, nil))
	wrapped, _ := json.Marshal(map[string]any{"head": head, "public_key": b.Root(), "lineage": b.Lineage[:1]})
	headFile := write("head.json", wrapped)
	bare, _ := json.Marshal(head)
	bareFile := write("bare.json", bare)

	run := func(path string, a verifyExportArgs) (bool, string) {
		t.Helper()
		var out bytes.Buffer
		ok, err := runVerifyExport(path, a, &out)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return ok, out.String()
	}
	var trust listFlag
	_ = trust.Set(b.Root() + ", ")
	if ok, out := run(pack, verifyExportArgs{trust: trust}); !ok || !strings.Contains(out, "VERIFIED: 3 chain rows") || !strings.Contains(out, "ok    signature") || strings.Contains(out, "FAIL") {
		t.Fatalf("trusted:\n%s", out)
	}
	for _, h := range []string{headFile, bareFile} {
		if ok, out := run(pack, verifyExportArgs{heads: listFlag{h}}); !ok || !strings.Contains(out, "archived head") {
			t.Fatalf("anchored by %s:\n%s", h, out)
		}
	}
	if ok, out := run(pack, verifyExportArgs{}); ok || !strings.Contains(out, "FAIL  trust") || !strings.Contains(out, "NOT VERIFIED: 1 check(s) failed") {
		t.Fatalf("unanchored:\n%s", out)
	}
	if ok, out := run(pack, verifyExportArgs{allowUnanchored: true}); !ok || !strings.Contains(out, "warn  nothing anchors") {
		t.Fatalf("allow-unanchored:\n%s", out)
	}
	if ok, out := run(second, verifyExportArgs{trust: trust, previous: first}); !ok || !strings.Contains(out, "links to the previous pack's last row") {
		t.Fatalf("previous:\n%s", out)
	}
	raw, _ := os.ReadFile(pack)
	altered := write("altered.json", bytes.Replace(raw, []byte(`"actor":"bot"`), []byte(`"actor":"eve"`), 1))
	if ok, out := run(altered, verifyExportArgs{trust: trust}); ok || !strings.Contains(out, "FAIL  signature") {
		t.Fatalf("altered:\n%s", out)
	}
	// Errors, not reports: no file, not a pack, a head that is not one.
	var out bytes.Buffer
	if _, err := runVerifyExport(filepath.Join(dir, "none.json"), verifyExportArgs{}, &out); err == nil {
		t.Fatal("a missing file verified")
	}
	if _, err := runVerifyExport(write("junk.json", []byte("{}")), verifyExportArgs{}, &out); err == nil {
		t.Fatal("junk verified")
	}
	if _, err := runVerifyExport(pack, verifyExportArgs{heads: listFlag{write("nohead.json", []byte(`{"x":1}`))}}, &out); err == nil {
		t.Fatal("a file that is not a head was read as one")
	}
}
