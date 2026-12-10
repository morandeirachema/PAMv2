package pgstore_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	serverauth "github.com/morandeirachema/pamv2/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// sharedPeopleDatabase is a shared database as Phase 4's second step left it:
// the server's people in its table (server), the agent broker's in its own
// schema's (broker, one per line of the VALUES list), each with the token
// "<name>-token". It returns the database's URL and a connection to it.
func sharedPeopleDatabase(t *testing.T, server []serverstore.User, broker string) (string, *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	dsn := scratchDatabase(t)
	srv, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range server {
		u.TokenHash = serverauth.TokenHash(u.Username + "-token")
		if err := srv.CreateUser(ctx, &u); err != nil {
			t.Fatal(err)
		}
	}
	srv.Close()
	legacy, err := pgstore.OpenLegacyIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Close()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if broker != "" {
		if _, err := conn.Exec(ctx, `INSERT INTO broker.users (username, role, groups, token_hash, created_at) VALUES `+broker); err != nil {
			t.Fatal(err)
		}
	}
	return dsn, conn
}

func countOf(t *testing.T, conn *pgx.Conn, q string, args ...any) int {
	t.Helper()
	var n int
	if err := conn.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPeopleMergeWithConsent is PAMv2's Phase 4, step 3: the agent broker's
// people move into the server's table only once an operator has read who
// gains what and confirmed that plan by its digest; until then the agent
// broker does not start, and a wrong digest moves no one. The move loses no
// row and no proof of a provider subject, and afterwards each program
// resolves the other's people with the rights the plan said.
func TestPeopleMergeWithConsent(t *testing.T) {
	ctx := context.Background()
	h := serverauth.TokenHash
	dsn, conn := sharedPeopleDatabase(t,
		[]serverstore.User{{Username: "sam", Role: "admin"}, {Username: "uma", Role: "user"}},
		`('ada', 'admin', '{}', '`+h("ada-token")+`', '2026-01-02T03:04:05Z'),
		 ('bob', 'approver', '{sre}', '`+h("bob-token")+`', now())`)
	if _, err := conn.Exec(ctx, `INSERT INTO broker.user_subjects (user_id, issuer, subject, created_by)
		SELECT id, 'https://idp.example', 'bob-sub', 'admin' FROM broker.users WHERE username = 'bob'`); err != nil {
		t.Fatal(err)
	}

	// The agent broker does not start while its people have not moved.
	if st, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema); err == nil || !strings.Contains(err.Error(), "-merge-people") {
		if st != nil {
			st.Close()
		}
		t.Fatalf("the agent broker started with its people unmoved: %v", err)
	}

	// The plan says who gains what, and moves no one.
	o := pgstore.MergeOptions{Reserved: store.ReservedName}
	plan, err := pgstore.MergePeople(ctx, dsn, "", o)
	if err != nil || plan.Done || plan.Applied || len(plan.Stops) != 0 || len(plan.Digest) != 16 {
		t.Fatalf("the plan: %+v %v", plan, err)
	}
	text := strings.Join(plan.Lines, "\n")
	for _, want := range []string{
		"move  ada, admin: also admin in the server",
		"move  bob, approver (groups sre): also approver in the server",
		"keep  sam, admin: admin in the agent broker too",
		"keep  uma, user: user in the agent broker too",
		"approvers: admits roles and groups",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan does not say %q:\n%s", want, text)
		}
	}
	if n := countOf(t, conn, `SELECT count(*) FROM broker.users`); n != 2 {
		t.Fatalf("showing the plan moved people: %d left", n)
	}

	// A digest that is not the plan's moves no one.
	o.Confirm = "0000000000000000"
	if _, err := pgstore.MergePeople(ctx, dsn, "", o); err == nil || !strings.Contains(err.Error(), plan.Digest) {
		t.Fatalf("a wrong digest: %v", err)
	}
	if n := countOf(t, conn, `SELECT count(*) FROM broker.users`); n != 2 {
		t.Fatalf("a wrong digest moved people: %d left", n)
	}

	// The plan's digest moves them, in one transaction, and records it.
	o.Confirm = plan.Digest
	done, err := pgstore.MergePeople(ctx, dsn, "", o)
	if err != nil || !done.Applied {
		t.Fatalf("the merge: %+v %v", done, err)
	}
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('broker.users') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("the agent broker's own table of people is still there: %v %v", exists, err)
	}
	var adaCreated time.Time
	var bobGroups []string
	if err := conn.QueryRow(ctx, `SELECT created_at FROM public.users WHERE username = 'ada' AND role = 'admin' AND token_hash = $1`, h("ada-token")).Scan(&adaCreated); err != nil || !adaCreated.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("ada, as she was: %v %v", adaCreated, err)
	}
	if err := conn.QueryRow(ctx, `SELECT groups FROM public.users WHERE username = 'bob' AND role = 'approver'`).Scan(&bobGroups); err != nil || !slices.Equal(bobGroups, []string{"sre"}) {
		t.Fatalf("bob, as he was: %v %v", bobGroups, err)
	}
	if n := countOf(t, conn, `SELECT count(*) FROM broker.user_subjects b JOIN public.users u ON u.id = b.user_id WHERE u.username = 'bob' AND b.subject = 'bob-sub'`); n != 1 {
		t.Fatalf("bob's proof did not follow him: %d", n)
	}
	if n := countOf(t, conn, `SELECT count(*) FROM broker.audit_events WHERE action = 'people.merged' AND detail = $1`, "moved:2 one:0 digest:"+plan.Digest); n != 1 {
		t.Fatalf("the merge is not on record: %d rows", n)
	}

	// The agent broker starts, and each program resolves the other's people.
	st, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatalf("the agent broker after the merge: %v", err)
	}
	defer st.Close()
	srv, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	serverSide, err := serverauth.NewResolver(srv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := serverSide.Resolve(ctx, "ada-token"); err != nil || !p.IsAdmin() {
		t.Fatalf("the server resolves ada: %+v %v", p, err)
	}
	brokerSide := apiResolver(srv)
	if p, err := brokerSide.Resolve(ctx, "sam-token"); err != nil || !p.IsAdmin() {
		t.Fatalf("the agent broker resolves sam: %+v %v", p, err)
	}
	if p, err := brokerSide.Resolve(ctx, "bob-token"); err != nil || p.Role != serverauth.RoleApprover || !slices.Equal(p.ApproverGroups(), []string{"approver", "sre"}) {
		t.Fatalf("the agent broker resolves bob: %+v %v", p, err)
	}

	// Done is done: a second run says so, and moves nothing.
	if again, err := pgstore.MergePeople(ctx, dsn, "", pgstore.MergeOptions{Reserved: store.ReservedName}); err != nil || !again.Done {
		t.Fatalf("a second run: %+v %v", again, err)
	}
}

// TestAPersonInBothStopsTheMerge: a name both programs hold is one person only
// if the operator says so (-same), and a person of the server under a name
// the agent broker keeps for itself, or under an agent's name, stops the
// merge until they are renamed: nothing moves on a plan with a stop. Said to
// be one person, they keep the server's row, role and token, and gain the
// agent broker's groups and proofs.
func TestAPersonInBothStopsTheMerge(t *testing.T) {
	ctx := context.Background()
	h := serverauth.TokenHash
	dsn, conn := sharedPeopleDatabase(t,
		[]serverstore.User{{Username: "Cy", Role: "user"}, {Username: "agent", Role: "auditor"}, {Username: "bot", Role: "auditor"}},
		`('cy', 'approver', '{dba}', '`+h("cy-broker-token")+`', now())`)
	if _, err := conn.Exec(ctx, `INSERT INTO broker.agent_keys (name, owner, token_hash) VALUES ('bot', 'cy', 'h-bot')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO broker.user_subjects (user_id, issuer, subject, created_by)
		SELECT id, 'https://idp.example', 'cy-sub', 'admin' FROM broker.users WHERE username = 'cy'`); err != nil {
		t.Fatal(err)
	}

	o := pgstore.MergeOptions{Reserved: store.ReservedName}
	plan, err := pgstore.MergePeople(ctx, dsn, "", o)
	if err != nil {
		t.Fatal(err)
	}
	stops := strings.Join(plan.Stops, "\n")
	for _, want := range []string{"cy: a person in both programs", "agent: a person of the server under a name the agent broker keeps", "bot: a person of the server under an agent's name"} {
		if !strings.Contains(stops, want) {
			t.Errorf("the plan does not stop on %q:\n%s", want, stops)
		}
	}
	o.Confirm = plan.Digest
	if _, err := pgstore.MergePeople(ctx, dsn, "", o); !errors.Is(err, pgstore.ErrMergeStopped) {
		t.Fatalf("a plan with stops went ahead: %v", err)
	}
	if n := countOf(t, conn, `SELECT count(*) FROM broker.users`); n != 1 {
		t.Fatalf("a stopped plan moved people: %d left", n)
	}

	// The operator renames the two in the server and says cy is one person.
	if _, err := conn.Exec(ctx, `UPDATE public.users SET username = username || '-ops' WHERE username IN ('agent', 'bot')`); err != nil {
		t.Fatal(err)
	}
	o = pgstore.MergeOptions{Reserved: store.ReservedName, Same: []string{"cy"}}
	plan, err = pgstore.MergePeople(ctx, dsn, "", o)
	if err != nil || len(plan.Stops) != 0 {
		t.Fatalf("the plan once settled: %+v %v", plan, err)
	}
	if text := strings.Join(plan.Lines, "\n"); !strings.Contains(text, "one   Cy: one person, the server's row, role user and token; gains the groups dba; gains 1 proof(s) of a provider subject; the agent broker's token for them stops working; in the agent broker now user, no longer approver") {
		t.Fatalf("the plan does not say what being one person means:\n%s", text)
	}
	o.Confirm = plan.Digest
	if done, err := pgstore.MergePeople(ctx, dsn, "", o); err != nil || !done.Applied {
		t.Fatalf("the merge: %+v %v", done, err)
	}
	var role string
	var groups []string
	var cyID int64
	if err := conn.QueryRow(ctx, `SELECT id, role, groups FROM public.users WHERE username = 'Cy' AND token_hash = $1`, h("Cy-token")).Scan(&cyID, &role, &groups); err != nil || role != "user" || !slices.Equal(groups, []string{"dba"}) {
		t.Fatalf("Cy, one person: %s %v %v", role, groups, err)
	}
	if n := countOf(t, conn, `SELECT count(*) FROM public.users WHERE lower(username) = 'cy'`); n != 1 {
		t.Fatalf("Cy is %d people", n)
	}
	if n := countOf(t, conn, `SELECT count(*) FROM broker.user_subjects WHERE user_id = $1 AND subject = 'cy-sub'`, cyID); n != 1 {
		t.Fatalf("Cy's proof did not follow: %d", n)
	}
	if n := countOf(t, conn, `SELECT count(*) FROM public.users WHERE token_hash = $1`, h("cy-broker-token")); n != 0 {
		t.Fatal("the agent broker's token for Cy still works")
	}
}

// TestPeopleFromScratch: a database the agent broker starts on with no people
// of its own needs no merge; a person it creates is the server's.
func TestPeopleFromScratch(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	st, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	r := apiResolver(srv)
	if err := st.CreateUser(ctx, &store.User{Username: "dee", Role: "auditor", Groups: []string{"ops"}, TokenHash: serverauth.TokenHash("dee-token")}); err != nil {
		t.Fatal(err)
	}
	if rows, err := srv.ListUsersNamed(ctx, "dee"); err != nil || len(rows) != 1 || !slices.Equal(rows[0].Groups, []string{"ops"}) {
		t.Fatalf("the server's table holds dee: %+v %v", rows, err)
	}
	if p, err := r.Resolve(ctx, "dee-token"); err != nil || p.Role != serverauth.RoleAuditor {
		t.Fatalf("dee resolves: %+v %v", p, err)
	}
	if plan, err := pgstore.MergePeople(ctx, dsn, "", pgstore.MergeOptions{Reserved: store.ReservedName}); err != nil || !plan.Done {
		t.Fatalf("nothing to merge: %+v %v", plan, err)
	}
}

// TestTheServersSignInsAreProofsHere (PAMv2's Phase 4): the server's record
// of single sign-on subjects says, here, who is behind a subject and since
// when they have proven it: the server verified the provider's ID token. A
// subject of another issuer, or nobody's, is no one.
func TestTheServersSignInsAreProofsHere(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	st, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	const idp = "https://idp.example"
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if created, err := srv.BindSSOSubject(ctx, &serverstore.SSOSubject{Username: "dana", Source: "oidc", Issuer: idp, Subject: "00u-dana"}, t0); err != nil || !created {
		t.Fatalf("dana signs in to the server: %v %v", created, err)
	}
	if name, err := st.SignedInAs(ctx, idp, "00u-dana"); err != nil || name != "dana" {
		t.Fatalf("who signed in with the subject: %q %v", name, err)
	}
	for _, miss := range [][2]string{{"https://other.example", "00u-dana"}, {idp, "00u-nobody"}} {
		if name, err := st.SignedInAs(ctx, miss[0], miss[1]); !errors.Is(err, store.ErrNotFound) || name != "" {
			t.Fatalf("%v is no one's: %q %v", miss, name, err)
		}
	}
	if at, err := st.ProvenAt(ctx, "dana", idp); err != nil || !at.Equal(t0) {
		t.Fatalf("dana's proof at the issuer: %v %v", at, err)
	}
	if _, err := st.ProvenAt(ctx, "dana", "https://other.example"); err == nil {
		t.Fatal("a proof at an issuer she never signed in through")
	}
	// A later sign-in is a later proof.
	t1 := t0.Add(time.Hour)
	if _, err := srv.BindSSOSubject(ctx, &serverstore.SSOSubject{Username: "dana", Source: "oidc", Issuer: idp, Subject: "00u-dana"}, t1); err != nil {
		t.Fatal(err)
	}
	if at, err := st.ProvenAt(ctx, "DANA", idp); err != nil || !at.Equal(t1) {
		t.Fatalf("dana's latest proof, by her name in capitals: %v %v", at, err)
	}
}

// TestTheServersAgentKeysJoinTheAgentBroker (PAMv2's Phase 5, step 4): the
// server's own broker gave way, and its agents' keys join this program's on
// its next start, so an agent keeps the token it has; the server's table goes.
// A key this program would not have made stops the move, naming it.
func TestTheServersAgentKeysJoinTheAgentBroker(t *testing.T) {
	ctx := context.Background()
	h := serverauth.TokenHash
	dsn := scratchDatabase(t)
	srv, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `INSERT INTO public.agent_keys (name, owner, token_hash, disabled, created_at, budget_per_day) VALUES
		('srv-bot', 'alice', $1, false, '2026-01-02T03:04:05Z', 50), ('old-bot', 'alice', $2, true, now(), NULL),
		('held-bot', 'alice', $3, false, now(), NULL), ('zero-bot', 'alice', $4, false, now(), 0)`,
		h("srv-bot-token"), h("old-bot-token"), h("held-bot-token"), h("zero-bot-token")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO public.agent_quarantine (subject, reason) VALUES ('Held-Bot', 'stopped')`); err != nil {
		t.Fatal(err)
	}
	st, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatalf("the agent broker's first start: %v", err)
	}
	defer st.Close()
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.agent_keys') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("the server's agent keys table is still there: %v %v", exists, err)
	}
	k, err := st.GetAgentKeyByTokenHash(ctx, h("srv-bot-token"))
	if err != nil || k.Name != "srv-bot" || k.Owner != "alice" || k.Disabled || !k.CreatedAt.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("the moved key: %+v %v", k, err)
	}
	if old, err := st.GetAgentKeyByName(ctx, "old-bot"); err != nil || !old.Disabled {
		t.Fatalf("a disabled key stays disabled: %+v %v", old, err)
	}
	// A stop on the server stays a stop: quarantine, and a budget of zero.
	for name, why := range map[string]string{"held-bot": "quarantined", "zero-bot": "budget was zero"} {
		if k, err := st.GetAgentKeyByName(ctx, name); err != nil || !k.Disabled || !strings.Contains(k.Purpose, why) {
			t.Fatalf("a key stopped on the server moved live: %+v %v", k, err)
		}
	}

	// A key this program would not have made stops the move, naming it.
	dsn = scratchDatabase(t)
	if s2, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema); err != nil {
		t.Fatal(err)
	} else {
		s2.Close()
	}
	c2, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close(ctx)
	// The first start dropped the empty table; put one back as a server from
	// before this step has it, with a key that has no owner.
	if _, err := c2.Exec(ctx, `CREATE TABLE public.agent_keys (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '',
		token_hash TEXT NOT NULL UNIQUE, disabled BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
		expires_at TIMESTAMPTZ, last_used_at TIMESTAMPTZ, budget_per_day INT);
		INSERT INTO public.agent_keys (name, owner, token_hash) VALUES ('orphan-bot', '', 'h-orphan');
		DELETE FROM public.schema_migrations WHERE version = 'broker/0055_server_agent_keys'`); err != nil {
		t.Fatal(err)
	}
	if s3, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema); err == nil || !strings.Contains(err.Error(), "orphan-bot") {
		if s3 != nil {
			s3.Close()
		}
		t.Fatalf("a key with no owner moved: %v", err)
	}
}

// apiResolver is the agent broker's resolver over the server's people, as
// program.Run builds it on PostgreSQL.
func apiResolver(srv *serverpg.PGStore) *serverauth.Resolver {
	return api.NewResolver("", nil).Over(srv, srv)
}
