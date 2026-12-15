package proxy_test

import (
	"context"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestLeavingAGroupClosesTheGateways is PAMv2's Phase 23 at the session
// gateways. A person's groups are now changed on their row after it is made,
// by an administrator or a provider (store.UpdateUserGroups, which both end
// in). Put in a group a grant names, the person opens the SSH gateway, the
// PostgreSQL proxy and the SQL Server proxy with what they already hold,
// their row's token and an open sign-in, and no grant written for them; taken
// out, every gateway refuses both at the next connection, the sign-in that
// had asserted the group included, because leaving takes the group from it
// too.
func TestLeavingAGroupClosesTheGateways(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	tg := seedTarget(t, st, v, host, port)
	fake := startFakePostgres(t, upstreamSecret)
	seedPGTarget(t, st, v, fake.addr)
	ctx := context.Background()
	pg, err := st.GetTargetByName(ctx, "pg-01")
	if err != nil {
		t.Fatal(err)
	}
	fakeSQL := startFakeMSSQL(t, upstreamSecret)
	seedMSSQLTarget(t, st, v, fakeSQL.addr)
	sql, err := st.GetTargetByName(ctx, "sql-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{tg.ID, pg.ID, sql.ID} {
		if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: id, SubjectType: store.GrantSubjectGroup, Subject: "dbas"}); err != nil {
			t.Fatal(err)
		}
	}
	// Dana: a row with a token of its own, and a sign-in opened while her
	// provider asserted nothing.
	const rowToken, signIn = "pamt_dana-row-token", "dana-sign-in-token"
	dana := &store.User{Username: "dana", Role: string(auth.RoleUser), TokenHash: auth.TokenHash(rowToken)}
	if err := st.CreateUser(ctx, dana); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, &store.Session{Username: "dana", Role: string(auth.RoleUser), TokenHash: auth.TokenHash(signIn), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sshAddr := serveProxy(t, px)
	dbx, err := proxy.NewDB(st, v, resolver, proxy.DBConfig{RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	dbAddr := serveDBProxy(t, dbx)
	sqlAddr := serveMSSQLProxy(t, newMSSQLProxy(t, st, v, proxy.MSSQLConfig{}))

	viaSSH := func(key string) error {
		t.Helper()
		c, err := dialProxy(t, sshAddr, upstreamUser+"@web-01", key)
		if err != nil {
			return err
		}
		defer c.Close()
		sess, err := c.NewSession()
		if err != nil {
			return err
		}
		out, err := sess.Output("whoami")
		if err == nil && string(out) != targetOutput {
			t.Fatalf("the target said %q", out)
		}
		return err
	}
	viaPostgres := func(key string) error {
		t.Helper()
		conn, err := net.DialTimeout("tcp", dbAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fe := pgproto3.NewFrontend(conn, conn)
		fe.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "dbuser@pg-01", "database": "appdb"}})
		if err := fe.Flush(); err != nil {
			t.Fatal(err)
		}
		if msg, err := fe.Receive(); err != nil {
			return err
		} else if _, ok := msg.(*pgproto3.AuthenticationCleartextPassword); !ok {
			return fmt.Errorf("expected a password request, got %T", msg)
		}
		fe.Send(&pgproto3.PasswordMessage{Password: key})
		if err := fe.Flush(); err != nil {
			t.Fatal(err)
		}
		for {
			msg, err := fe.Receive()
			if err != nil {
				return err
			}
			switch m := msg.(type) {
			case *pgproto3.ErrorResponse:
				return fmt.Errorf("refused: %s", m.Message)
			case *pgproto3.ReadyForQuery:
				fe.Send(&pgproto3.Terminate{})
				_ = fe.Flush()
				return nil
			}
		}
	}
	viaSQLServer := func(key string) error {
		t.Helper()
		_, _, err := dialMSSQLProxy(t, sqlAddr, "sql_svc@sql-01", key, "orders")
		return err
	}
	doors := []struct {
		name string
		open func(key string) error
	}{{"the SSH gateway", viaSSH}, {"the PostgreSQL proxy", viaPostgres}, {"the SQL Server proxy", viaSQLServer}}
	keys := []struct{ name, key string }{{"her row's token", rowToken}, {"her open sign-in", signIn}}
	each := func(want bool, when string) {
		t.Helper()
		for _, d := range doors {
			for _, k := range keys {
				err := d.open(k.key)
				if want && err != nil {
					t.Fatalf("%s: %s with %s: %v", when, d.name, k.name, err)
				}
				if !want && err == nil {
					t.Fatalf("%s: %s opened with %s", when, d.name, k.name)
				}
			}
		}
	}
	setGroups := func(groups ...string) {
		t.Helper()
		if _, _, err := st.UpdateUserGroups(ctx, dana.ID, func([]string) []string { return groups }); err != nil {
			t.Fatal(err)
		}
	}

	each(false, "in no group")
	setGroups("dbas")
	each(true, "put in the group")
	if grants, _ := st.ListTargetGrants(ctx, tg.ID); len(grants) != 1 {
		t.Fatalf("a grant was written for her: %+v", grants)
	}
	setGroups()
	each(false, "taken out of the group")

	// A sign-in that itself asserted the group loses it with the row.
	const asserted = "dana-sign-in-that-asserted"
	if err := st.CreateSession(ctx, &store.Session{Username: "dana", Role: string(auth.RoleUser), TokenHash: auth.TokenHash(asserted), ExpiresAt: time.Now().Add(time.Hour), Groups: []string{"dbas", "staff"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserSignInGroups(ctx, dana.ID, []string{"dbas", "staff"}); err != nil {
		t.Fatal(err)
	}
	keys = append(keys, struct{ name, key string }{"a sign-in that asserted the group", asserted})
	setGroups("dbas")
	each(true, "in the group by her row and by her sign-in")
	setGroups()
	each(false, "taken out, the sign-in's word notwithstanding")
	if s, err := st.GetSessionByTokenHash(ctx, auth.TokenHash(asserted)); err != nil || !slices.Equal(s.Groups, []string{"staff"}) {
		t.Fatalf("the sign-in after she left: %+v %v", s, err)
	}
}
