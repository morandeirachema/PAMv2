package session

import (
	"context"
	"testing"
)

// TestAuditDetail covers the one function that writes the session id onto a
// row, and the one that reads it back.
func TestAuditDetail(t *testing.T) {
	ctx := WithID(context.Background(), "ab12cd34ef56ab78")
	cases := []struct{ in, want string }{
		{"target:web-01", "target:web-01 session:ab12cd34ef56ab78"},
		{"", "session:ab12cd34ef56ab78"},
		// A row that already names a session is left alone: two session
		// fields would not say which is meant.
		{"invite:3 session:ffffffffffffffff mode:view", "invite:3 session:ffffffffffffffff mode:view"},
		// …but a value that merely CONTAINS the key is not a field.
		{"cmd:echo xsession:1", "cmd:echo xsession:1 session:ab12cd34ef56ab78"},
	}
	for _, c := range cases {
		if got := AuditDetail(ctx, c.in); got != c.want {
			t.Errorf("AuditDetail(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// No id in the context: nothing is added, anywhere.
	if got := AuditDetail(context.Background(), "target:web-01"); got != "target:web-01" {
		t.Errorf("AuditDetail without an id = %q", got)
	}
	if ctx2 := WithID(context.Background(), ""); IDFrom(ctx2) != "" {
		t.Error("an empty id was stored in the context")
	}

	read := map[string]string{
		"target:web-01 session:ab12cd34ef56ab78":      "ab12cd34ef56ab78",
		"session:ab12cd34ef56ab78":                    "ab12cd34ef56ab78",
		"target:web-01":                               "",
		"cmd:echo xsession:1":                         "",
		"invite:3 session:ffffffffffffffff mode:view": "ffffffffffffffff",
		"": "",
		// The supervisory rows quote the id; it reads the same.
		`session:"ab12cd34ef56ab78" approve:true`: "ab12cd34ef56ab78",
		// An id typed INSIDE a quoted value is part of that value, wherever
		// in it and whatever follows — never a field.
		`target:w cmd:"echo session:ab12cd34ef56ab78 done"`:        "",
		`target:w cmd:"x \" session:ab12cd34ef56ab78 \" y" path:z`: "",
		`cmd:"a session:forged b" session:ab12cd34ef56ab78`:        "ab12cd34ef56ab78",
	}
	for detail, want := range read {
		if got := AuditIDOf(detail); got != want {
			t.Errorf("AuditIDOf(%q) = %q, want %q", detail, got, want)
		}
	}
}

// TestRegisterKeepsAPresetID: an id minted before registration is the id the
// registry lists the session under.
func TestRegisterKeepsAPresetID(t *testing.T) {
	r := NewRegistry()
	id := NewID()
	if got := r.Register(Info{ID: id, Actor: "alice", Target: "web-01"}, func() {}); got != id {
		t.Fatalf("Register returned %q, want the preset %q", got, id)
	}
	if other := r.Register(Info{Actor: "bob", Target: "web-01"}, func() {}); other == "" || other == id {
		t.Fatalf("Register without a preset id returned %q", other)
	}
	if n := len(r.List()); n != 2 {
		t.Fatalf("registry lists %d sessions, want 2", n)
	}
}
