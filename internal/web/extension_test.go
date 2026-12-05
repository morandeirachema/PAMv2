package web

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// extensionRun is what testdata/extension_harness.js reports.
type extensionRun struct {
	MappedPage, UnmappedPage, CleartextPage, CleartextOptIn, SubFrame struct {
		Reply   map[string]any `json:"reply"`
		Fetched []string       `json:"fetched"`
	}
	ScriptedClick struct {
		Offered bool             `json:"offered"`
		Sent    []map[string]any `json:"sent"`
		Filled  string           `json:"filled"`
	}
	RealClick struct {
		Sent   []map[string]any `json:"sent"`
		Filled string           `json:"filled"`
	}
	CleartextSite, CleartextSiteOptIn, UnmappedSite struct {
		Offered bool `json:"offered"`
	}
	Normalize []string `json:"normalize"`
}

// TestExtensionFillsOnlyForAPersonOnTheMappedSite runs the browser extension's
// own scripts (extension/, Phase 147) under node with a stand-in browser. The
// extension had no test at all, and the 2026-12 review found what one would
// have: the fill button lives in the page, its handler did not ask whether a
// click was a person's, and the background revealed whatever credential id a
// message named. So any script on a mapped site (the site's own, an injected
// one, a third party's) could add a password field, press the button and read
// the vaulted password with nobody at the keyboard; and the page, not the
// extension's settings, chose which credential.
func TestExtensionFillsOnlyForAPersonOnTheMappedSite(t *testing.T) {
	bin := node(t)
	out, err := exec.Command(bin, filepath.Join("testdata", "extension_harness.js"), filepath.Join("..", "..", "extension")).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("the harness failed: %v\n%s", err, ee.Stderr)
		}
		t.Fatal(err)
	}
	var r extensionRun
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("harness output: %v\n%s", err, out)
	}
	ok := func(reply map[string]any) bool { v, _ := reply["ok"].(bool); return v }
	reveal := func(id string) string { return "https://pam.example/api/credentials/" + id + "/reveal" }

	// The background takes the credential from the site that is asking, as the
	// browser reports it, and never from the message.
	if !ok(r.MappedPage.Reply) || len(r.MappedPage.Fetched) != 1 || r.MappedPage.Fetched[0] != reveal("7") {
		t.Errorf("a mapped page asking for credential 999 fetched %v (reply %v); want only the credential mapped to it, 7", r.MappedPage.Fetched, r.MappedPage.Reply)
	}
	if ok(r.UnmappedPage.Reply) || len(r.UnmappedPage.Fetched) != 0 {
		t.Errorf("a page with no mapping was given a credential: fetched %v", r.UnmappedPage.Fetched)
	}
	if ok(r.CleartextPage.Reply) || len(r.CleartextPage.Fetched) != 0 {
		t.Errorf("an http page was given the credential mapped to the https site of the same name: fetched %v", r.CleartextPage.Fetched)
	}
	if !ok(r.CleartextOptIn.Reply) || len(r.CleartextOptIn.Fetched) != 1 || r.CleartextOptIn.Fetched[0] != reveal("9") {
		t.Errorf("a site mapped as http:// on purpose was refused: %v %v", r.CleartextOptIn.Reply, r.CleartextOptIn.Fetched)
	}
	if ok(r.SubFrame.Reply) || len(r.SubFrame.Fetched) != 0 {
		t.Errorf("a frame inside a page was given a credential: fetched %v", r.SubFrame.Fetched)
	}

	// The button answers a person's click and nothing else.
	if !r.ScriptedClick.Offered {
		t.Fatal("no button was offered on the mapped site: the harness is not exercising the content script")
	}
	if len(r.ScriptedClick.Sent) != 0 || r.ScriptedClick.Filled != "" {
		t.Errorf("a click made by the page's own script revealed the credential: sent %v, filled %q", r.ScriptedClick.Sent, r.ScriptedClick.Filled)
	}
	if len(r.RealClick.Sent) != 1 || r.RealClick.Filled != "S3cret" {
		t.Errorf("a person's click did not fill: sent %v, filled %q", r.RealClick.Sent, r.RealClick.Filled)
	} else if _, named := r.RealClick.Sent[0]["credentialId"]; named {
		t.Errorf("the page-side script still names the credential: %v", r.RealClick.Sent[0])
	}
	if r.CleartextSite.Offered {
		t.Error("the button was offered on an http page of a site mapped for https")
	}
	if !r.CleartextSiteOptIn.Offered {
		t.Error("the button was not offered on a site mapped as http:// on purpose")
	}
	if r.UnmappedSite.Offered {
		t.Error("the button was offered on a site with no mapping")
	}

	// What a person types in settings becomes one spelling of a site.
	want := []string{"intranet.example.com", "intranet.example.com", "http://legacy.local", "", "intranet.example.com"}
	if strings.Join(r.Normalize, "|") != strings.Join(want, "|") {
		t.Errorf("normalizeSite = %q, want %q", r.Normalize, want)
	}
}

// TestExtensionScriptsParse is the floor for the three scripts nothing else
// reads: a typo in one ships otherwise, since no build step touches them.
func TestExtensionScriptsParse(t *testing.T) {
	bin := node(t)
	for _, name := range []string{"background.js", "content.js", "options.js"} {
		if out, err := exec.Command(bin, "--check", filepath.Join("..", "..", "extension", name)).CombinedOutput(); err != nil {
			t.Errorf("%s is not valid JavaScript:\n%s", name, out)
		}
	}
}
