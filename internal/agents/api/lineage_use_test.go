package api

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
)

// TestWhatTheRecordSaysOfACredential (PAMv2's Phase 36): from the rows of an
// agent's calls to what the lineage says of each credential it is admitted
// to. "unused" is a candidate for removal, so it is said only when every call
// that could have opened the credential is accounted for by another; where
// the record leaves a doubt, it says so.
func TestWhatTheRecordSaysOfACredential(t *testing.T) {
	ctx := context.Background()
	start := time.Now().Add(-time.Hour)
	row := func(n int, action, actor, tool, args, rest string) store.ChainEvent {
		return store.ChainEvent{TS: start.Add(time.Duration(n) * time.Minute), Actor: actor, Action: action,
			Detail: fmt.Sprintf("call:c%d tool:%s args:{%s}%s", n, broker.Field(tool, 64), args, rest)}
	}
	arg := func(k, v string) string {
		return fmt.Sprintf("%s=%s", broker.Field(k, 64), broker.Field(fmt.Sprintf("%q", v), 160))
	}
	on := arg("target", "t1")
	as := func(who string) string { return on + "," + arg("username", who) }
	const ran, failed = store.ActionToolCallExecuted, store.ActionToolCallFailed
	old := start.Add(-24 * time.Hour)
	pw := func(id int64, user string) store.Credential {
		return store.Credential{ID: id, Username: user, Kind: store.CredPassword, CreatedAt: old}
	}
	two := []store.Credential{pw(1, "reader"), pw(2, "writer")}
	login := func(id int64, user string) store.Credential {
		return store.Credential{ID: id, Kind: store.CredOAuthLogin, ForUser: user, CreatedAt: old}
	}
	serverRow := func(action, detail string) store.AuditEvent {
		return store.AuditEvent{Actor: "bot", Action: action, Detail: detail}
	}
	young := pw(3, "writer")
	young.CreatedAt = start.Add(30 * time.Minute)

	for _, c := range []struct {
		name   string
		kind   string
		creds  []store.Credential
		rows   []store.ChainEvent
		server []store.AuditEvent // pam-server's own rows; nil: the call is served here
		want   []string
	}{
		{"no call", store.TargetKindPostgres, two, nil, nil, []string{UseUnused, UseUnused}},
		{"the account it named", store.TargetKindPostgres, two, []store.ChainEvent{row(1, ran, "bot", "db_query", as("reader"), "")}, nil, []string{UseUsed, UseUnused}},
		{"the only one there is", store.TargetKindPostgres, two[:1], []store.ChainEvent{row(1, ran, "bot", "db_query", on, "")}, nil, []string{UseUsed}},
		{"it named none, and now there are two", store.TargetKindPostgres, two, []store.ChainEvent{row(1, ran, "bot", "db_query", on, "")}, nil, []string{UseNotSaid, UseNotSaid}},
		{"it failed naming one", store.TargetKindPostgres, two, []store.ChainEvent{row(1, failed, "bot", "db_query", as("writer"), "")}, nil, []string{UseUnused, UseNotSaid}},
		{"two under one account", store.TargetKindSSH, []store.Credential{pw(1, "root"), pw(2, "root")}, []store.ChainEvent{row(1, ran, "bot", "ssh_exec", as("root"), "")}, nil, []string{UseNotSaid, UseNotSaid}},
		{"made after the last call", store.TargetKindPostgres, []store.Credential{pw(1, "reader"), young}, []store.ChainEvent{row(1, ran, "bot", "db_query", on, "")}, nil, []string{UseNotSaid, UseUnused}},
		{"it only looked at the list", store.TargetKindPostgres, two, []store.ChainEvent{row(1, ran, "bot", "list_credentials", on, "")}, nil, []string{UseUnused, UseUnused}},
		{"it only asked for the grant", store.TargetKindPostgres, two, []store.ChainEvent{row(1, ran, "bot", "request_access", on, "")}, nil, []string{UseUnused, UseUnused}},
		{"it was refused", store.TargetKindPostgres, two, []store.ChainEvent{row(1, store.ActionToolCallDenied, "bot", "db_query", as("reader"), "")}, nil, []string{UseUnused, UseUnused}},
		{"its outcome is not on record", store.TargetKindPostgres, two, []store.ChainEvent{row(1, store.ActionToolCallRequested, "bot", "db_query", as("writer"), "")}, nil, []string{UseUnused, UseNotSaid}},
		{"asked, then refused", store.TargetKindPostgres, two, []store.ChainEvent{row(1, store.ActionToolCallRequested, "bot", "db_query", as("writer"), ""),
			row(1, store.ActionToolCallStopped, "bot", "db_query", as("writer"), "")}, nil, []string{UseUnused, UseUnused}},
		{"asked, then executed", store.TargetKindPostgres, two, []store.ChainEvent{row(1, store.ActionToolCallRequested, "bot", "db_query", as("writer"), ""),
			row(1, ran, "bot", "db_query", as("writer"), "")}, nil, []string{UseUnused, UseUsed}},
		{"another agent's call", store.TargetKindPostgres, two, []store.ChainEvent{row(1, ran, "other", "db_query", as("reader"), "")}, nil, []string{UseUnused, UseUnused}},
		{"a call it handed on", store.TargetKindPostgres, two, []store.ChainEvent{row(1, ran, "child", "db_query", as("reader"), " actor_chain:bot>child")}, nil, []string{UseUnused, UseUnused}},
		{"a request carries them all", store.TargetKindHTTP, []store.Credential{{ID: 1, Kind: store.CredBearer, CreatedAt: old}, {ID: 2, Kind: store.CredHeader, CreatedAt: old}},
			[]store.ChainEvent{row(1, ran, "bot", "http_call", on, "")}, nil, []string{UseUsed, UseUsed}},
		{"an upstream's tool, for alice", store.TargetKindMCP, []store.Credential{login(1, "alice"), login(2, "carol")},
			[]store.ChainEvent{row(1, ran, "bot", "t1__search", "", ` user:"alice"`)}, nil, []string{UseUsed, UseUnused}},
		{"a request that failed", store.TargetKindHTTP, []store.Credential{{ID: 1, Kind: store.CredBearer, CreatedAt: old}},
			[]store.ChainEvent{row(1, failed, "bot", "http_call", on, "")}, nil, []string{UseNotSaid}},
		{"the server says the account, whatever was asked", store.TargetKindSSH, two, []store.ChainEvent{row(1, ran, "bot", "ssh_exec", as("writer"), "")},
			[]store.AuditEvent{serverRow("ssh.exec", "target:t1 user:reader exit:0")}, []string{UseUsed, UseUnused}},
		{"the server's row is not on record", store.TargetKindSSH, two, []store.ChainEvent{row(1, ran, "bot", "ssh_exec", on, "")},
			[]store.AuditEvent{serverRow("ssh.exec", "target:t1-other user:reader exit:0")}, []string{UseNotSaid, UseNotSaid}},
		{"the server's ssh_exec failed", store.TargetKindSSH, two, []store.ChainEvent{row(1, failed, "bot", "ssh_exec", on, "")},
			[]store.AuditEvent{}, []string{UseNotSaid, UseNotSaid}},
		{"the server names the credential", store.TargetKindWinRM, []store.Credential{pw(1, "svc"), pw(2, "svc")}, []store.ChainEvent{row(1, ran, "bot", "winrm_exec", on, "")},
			[]store.AuditEvent{serverRow("credential.use", "credential:2 target:t1 cred_user:svc op:winrm")}, []string{UseUnused, UseUsed}},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := memstore.New()
			for i := range c.server {
				if err := st.AppendAudit(ctx, &c.server[i]); err != nil {
					t.Fatal(err)
				}
			}
			u := usesOf(c.rows, "bot", c.server != nil)["t1"]
			if u != nil && u.calls > 1 {
				t.Errorf("one call counted %d times", u.calls)
			}
			if c.server != nil {
				s := &Server{store: st}
				if err := s.readServerUses(ctx, "bot", &store.Target{Name: "t1", Kind: c.kind}, u, start, time.Now().Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			var got []string
			for i := range c.creds {
				got = append(got, credentialUse(&c.creds[i], c.kind, c.creds, u))
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%v, want %v", got, c.want)
			}
		})
	}
}
