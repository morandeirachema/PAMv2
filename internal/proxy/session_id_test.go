package proxy_test

// session_id_test.go covers Phase 297: every audit row a proxied connection
// writes carries one session id — the id the live registry lists it under —
// so two concurrent sessions by one person on one target can be told apart
// in the trail, which actor, target and time never could.

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/morandeirachema/pamv1/internal/auth"
	"github.com/morandeirachema/pamv1/internal/proxy"
	"github.com/morandeirachema/pamv1/internal/session"
	"github.com/morandeirachema/pamv1/internal/store"
	"github.com/morandeirachema/pamv1/internal/store/memstore"
	"github.com/morandeirachema/pamv1/internal/testutil"
)

// TestOneSessionOneIDOnEveryRow is the phase in one test. The same
// administrator opens two sessions to the same target at the same time and
// runs a command in each. Before this phase their eight rows were
// indistinguishable. Now they fall into exactly two groups — a start, an
// exec, a recording stamp and an end each — and each group's id is the id the
// registry showed for that session while it was live.
func TestOneSessionOneIDOnEveryRow(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	reg := session.NewRegistry()
	px, err := proxy.New(st, v, resolver, proxy.Config{
		HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, Sessions: reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)

	a, err := dialProxy(t, addr, "web-01", proxyAPIKey)
	if err != nil {
		t.Fatalf("dial a: %v", err)
	}
	defer a.Close()
	b, err := dialProxy(t, addr, "web-01", proxyAPIKey)
	if err != nil {
		t.Fatalf("dial b: %v", err)
	}
	defer b.Close()
	run := func(label string, newSession func() (execer, error)) {
		t.Helper()
		s, err := newSession()
		if err != nil {
			t.Fatalf("%s: new session: %v", label, err)
		}
		if _, err := s.Output("whoami"); err != nil {
			t.Fatalf("%s: exec: %v", label, err)
		}
		s.Close()
	}
	run("a", func() (execer, error) { return a.NewSession() })
	run("b", func() (execer, error) { return b.NewSession() })

	// Both connections are still open: the registry lists two sessions.
	var live []string
	testutil.WaitFor(t, 3*time.Second, func() bool {
		live = live[:0]
		for _, info := range reg.List() {
			live = append(live, info.ID)
		}
		return len(live) == 2
	})
	sort.Strings(live)
	if live[0] == live[1] {
		t.Fatalf("two sessions share the registry id %q", live[0])
	}
	a.Close()
	b.Close()

	// Group the trail by the id on each row.
	want := []string{"session.end", "session.record", "session.start", "ssh.exec"}
	var groups map[string]map[string]int
	testutil.WaitFor(t, 5*time.Second, func() bool {
		events, err := st.ListAudit(context.Background(), 200)
		if err != nil {
			t.Fatal(err)
		}
		groups = map[string]map[string]int{}
		for _, e := range events {
			id := session.AuditIDOf(e.Detail)
			if groups[id] == nil {
				groups[id] = map[string]int{}
			}
			groups[id][e.Action]++
		}
		for _, id := range live {
			for _, action := range want {
				if groups[id][action] != 1 {
					return false
				}
			}
		}
		return true
	})
	// No session row is left without an id, and there is no third group.
	if n := len(groups[""]); n != 0 {
		t.Fatalf("rows with no session id: %v", groups[""])
	}
	if len(groups) != 2 {
		t.Fatalf("the trail holds %d session ids, want the registry's 2: %v", len(groups), groups)
	}
	for _, id := range live {
		for _, action := range want {
			if groups[id][action] != 1 {
				t.Fatalf("session %s has %d %s row(s), want 1: %v", id, groups[id][action], action, groups[id])
			}
		}
	}
}

// execer is the part of an SSH session the test uses.
type execer interface {
	Output(cmd string) ([]byte, error)
	Close() error
}

// TestARefusedConnectionIsStampedToo: the id is minted before admission, so
// the row that REFUSES a connection carries one as well — every row of one
// attempt can be found together — while nothing is registered for a session
// that never existed.
func TestARefusedConnectionIsStampedToo(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	reg := session.NewRegistry()
	px, err := proxy.New(st, v, resolver, proxy.Config{
		HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, Sessions: reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)

	client, err := dialProxy(t, addr, "does-not-exist", proxyAPIKey)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if s, err := client.NewSession(); err == nil {
		s.Close()
		t.Fatal("a session to an unknown target was opened")
	}
	client.Close()

	var denied *store.AuditEvent
	testutil.WaitFor(t, 3*time.Second, func() bool {
		events, err := st.ListAudit(context.Background(), 50)
		if err != nil {
			t.Fatal(err)
		}
		for i := range events {
			if events[i].Action == "session.denied" {
				denied = &events[i]
				return true
			}
		}
		return false
	})
	if id := session.AuditIDOf(denied.Detail); len(id) != 16 {
		t.Fatalf("session.denied detail = %q, want it to end in a session id", denied.Detail)
	}
	if n := len(reg.List()); n != 0 {
		t.Fatalf("a refused connection left %d session(s) in the registry", n)
	}
}
