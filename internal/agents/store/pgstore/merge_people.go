package pgstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// MergeOptions are what an operator says to `pam-server -merge-people`.
type MergeOptions struct {
	// Same names the people both programs hold who are one person.
	Same []string
	// Confirm is the digest of the plan the operator read. Empty only shows
	// the plan.
	Confirm string
	// Reserved reports a name this program keeps for itself (store.ReservedName),
	// which no person of the server may then hold.
	Reserved func(string) bool
}

// MergePlan is what merging this program's people into the server's table
// does (PAMv2's Phase 4), person by person.
type MergePlan struct {
	// Lines say what happens to each person, in order.
	Lines []string
	// Stops say what stops the merge; it goes ahead only when there are none.
	Stops []string
	// Digest is what -confirm repeats: the plan's lines and stops, hashed,
	// so what is applied is exactly what was read.
	Digest string
	// Done says there is nothing to merge: the people are the server's.
	Done bool
	// Applied says the merge ran, in one transaction.
	Applied bool
}

// ErrMergeStopped is returned for a plan with stops.
var ErrMergeStopped = errors.New("the merge of people is stopped: settle what the plan says first")

// merger is one of this program's people and where they go.
type merger struct {
	id        int64
	username  string
	role      string
	groups    []string
	tokenHash string
	createdAt time.Time
	// into is the server's row they become (a name both programs hold, said
	// to be one person), 0 for a new row; intoGroups is that row's groups.
	into       int64
	intoGroups []string
}

// MergePeople shows, and with the plan's digest applies, the move of this
// program's people into the server's users table (PAMv2's Phase 4). Merging
// people widens what they may do: each of this program's people takes their
// role into the server, and each of the server's people takes theirs here,
// so nothing moves until an operator has read who gains what. The database is
// first brought to the migration before the move; the plan is computed, and
// applied, in one transaction under this program's migration lock, so what
// is applied is what the digest names; then every migration runs, and this
// program's empty table goes.
func MergePeople(ctx context.Context, url, schema string, o MergeOptions) (*MergePlan, error) {
	if schema == "" {
		schema = DefaultSchema
	}
	if !ValidSchema(schema) {
		return nil, fmt.Errorf("pgstore: %q is not a schema the agent broker can live in", schema)
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	defer pool.Close()
	if err := migrate(ctx, pool, schema, url, beforeOnePeople); err != nil {
		return nil, err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLock); err != nil {
		return nil, err
	}
	plan, movers, err := planMerge(ctx, tx, schema, o)
	if err != nil || plan.Done || o.Confirm == "" {
		return plan, err
	}
	if len(plan.Stops) > 0 {
		return plan, ErrMergeStopped
	}
	if o.Confirm != plan.Digest {
		return plan, fmt.Errorf("the plan's digest is %s, not %s: the people changed since it was read, or it was mistyped; read the plan again", plan.Digest, o.Confirm)
	}
	if err := applyMerge(ctx, tx, schema, movers, plan); err != nil {
		return plan, err
	}
	if err := tx.Commit(ctx); err != nil {
		return plan, err
	}
	plan.Applied = true
	if err := migrate(ctx, pool, schema, url, ""); err != nil {
		return plan, fmt.Errorf("the people moved, but the migrations after the move failed: %w", err)
	}
	return plan, nil
}

func planMerge(ctx context.Context, tx pgx.Tx, schema string, o MergeOptions) (*MergePlan, []merger, error) {
	q := func(table string) string { return pgx.Identifier{schema, table}.Sanitize() }
	plan := &MergePlan{}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, q("users")).Scan(&exists); err != nil {
		return nil, nil, err
	}
	if !exists {
		plan.Done = true
		plan.Lines = []string{"Nothing to merge: the agent broker's people are the server's already."}
		return plan, nil, nil
	}

	var movers []merger
	rows, err := tx.Query(ctx, `SELECT id, username, role, groups, token_hash, created_at FROM `+q("users")+` ORDER BY id`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var m merger
		if err := rows.Scan(&m.id, &m.username, &m.role, &m.groups, &m.tokenHash, &m.createdAt); err != nil {
			rows.Close()
			return nil, nil, err
		}
		movers = append(movers, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	proofs := map[int64]int{}
	rows, err = tx.Query(ctx, `SELECT user_id, count(*) FROM `+q("user_subjects")+` GROUP BY user_id`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			return nil, nil, err
		}
		proofs[id] = n
	}
	rows.Close()
	type person struct {
		id             int64
		username, role string
		groups         []string
	}
	var server []person
	rows, err = tx.Query(ctx, `SELECT id, username, role, groups FROM public.users ORDER BY id`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var p person
		if err := rows.Scan(&p.id, &p.username, &p.role, &p.groups); err != nil {
			rows.Close()
			return nil, nil, err
		}
		server = append(server, p)
	}
	rows.Close()
	agents := map[string]bool{}
	rows, err = tx.Query(ctx, `SELECT lower(name) FROM `+q("agent_keys"))
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, nil, err
		}
		agents[n] = true
	}
	rows.Close()

	same := map[string]bool{}
	for _, n := range o.Same {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			same[n] = true
		}
	}
	usedSame := map[string]bool{}
	merged := map[int64]bool{}
	plan.Lines = append(plan.Lines, "The agent broker's people, into the server's table:")
	for i := range movers {
		m := &movers[i]
		key := strings.ToLower(m.username)
		var ms []person
		for _, p := range server {
			if strings.ToLower(p.username) == key {
				ms = append(ms, p)
			}
		}
		switch {
		case len(ms) == 0:
			plan.Lines = append(plan.Lines, fmt.Sprintf("  move  %s, %s%s: also %s in the server", m.username, m.role, groupsNote(m.groups), m.role))
		case same[key] && len(ms) == 1:
			usedSame[key] = true
			p := ms[0]
			m.into, m.intoGroups = p.id, p.groups
			merged[p.id] = true
			line := fmt.Sprintf("  one   %s: one person, the server's row, role %s and token", p.username, p.role)
			if g := newGroups(p.groups, m.groups); len(g) > 0 {
				line += "; gains the groups " + strings.Join(g, ",")
			}
			if n := proofs[m.id]; n > 0 {
				line += fmt.Sprintf("; gains %d proof(s) of a provider subject", n)
			}
			line += "; the agent broker's token for them stops working"
			if p.role != m.role {
				line += fmt.Sprintf("; in the agent broker now %s, no longer %s", p.role, m.role)
			}
			plan.Lines = append(plan.Lines, line)
		case same[key]:
			usedSame[key] = true
			plan.Stops = append(plan.Stops, fmt.Sprintf("%s: the server holds %d people of that name in different cases; rename all but one of them first", m.username, len(ms)))
		default:
			plan.Stops = append(plan.Stops, fmt.Sprintf("%s: a person in both programs. If they are one person, say -same %s; if not, rename one of them first", m.username, key))
		}
	}
	plan.Lines = append(plan.Lines, "The server's people, people of the agent broker too:")
	for _, p := range server {
		if merged[p.id] {
			continue
		}
		key := strings.ToLower(p.username)
		switch {
		case o.Reserved != nil && o.Reserved(key):
			plan.Stops = append(plan.Stops, fmt.Sprintf("%s: a person of the server under a name the agent broker keeps for itself; rename them in the server first", p.username))
		case agents[key]:
			plan.Stops = append(plan.Stops, fmt.Sprintf("%s: a person of the server under an agent's name, and a person and an agent cannot share a name; rename one of them first", p.username))
		case slices.ContainsFunc(movers, func(m merger) bool { return strings.ToLower(m.username) == key }):
			// A name both hold: the agent broker's line says what stops it.
		default:
			plan.Lines = append(plan.Lines, fmt.Sprintf("  keep  %s, %s%s: %s in the agent broker too", p.username, p.role, groupsNote(p.groups), p.role))
		}
	}
	for n := range same {
		if !usedSame[n] {
			plan.Stops = append(plan.Stops, fmt.Sprintf("-same %s: no person of that name is in both programs", n))
		}
	}
	slices.Sort(plan.Stops)
	plan.Lines = append(plan.Lines,
		"From now on a policy rule's approvers: admits roles and groups, not a person's name: a name lives where whoever manages people can create it.")
	sum := sha256.Sum256([]byte(strings.Join(append(append([]string{}, plan.Lines...), plan.Stops...), "\n")))
	plan.Digest = hex.EncodeToString(sum[:8])
	return plan, movers, nil
}

func applyMerge(ctx context.Context, tx pgx.Tx, schema string, movers []merger, plan *MergePlan) error {
	q := func(table string) string { return pgx.Identifier{schema, table}.Sanitize() }
	newIDs := map[int64]int64{}
	moved, one := 0, 0
	for _, m := range movers {
		if m.into != 0 {
			if _, err := tx.Exec(ctx, `UPDATE public.users SET groups = $2 WHERE id = $1`, m.into, append(append([]string{}, m.intoGroups...), newGroups(m.intoGroups, m.groups)...)); err != nil {
				return err
			}
			newIDs[m.id] = m.into
			one++
			continue
		}
		groups := m.groups
		if groups == nil {
			groups = []string{}
		}
		var id int64
		err := tx.QueryRow(ctx, `INSERT INTO public.users (username, role, groups, token_hash, created_at) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			m.username, m.role, groups, m.tokenHash, m.createdAt).Scan(&id)
		if err != nil {
			return fmt.Errorf("moving %s: %w", m.username, err)
		}
		newIDs[m.id] = id
		moved++
	}
	// The proofs of who holds which provider subject follow their person, by
	// way of negative ids so that no row is moved twice; the sign-ins under
	// way end, as they would on a restart's lapse.
	for _, stmt := range []string{
		`ALTER TABLE ` + q("user_subjects") + ` DROP CONSTRAINT IF EXISTS user_subjects_user_id_fkey`,
		`ALTER TABLE ` + q("signin_states") + ` DROP CONSTRAINT IF EXISTS signin_states_user_id_fkey`,
		`UPDATE ` + q("user_subjects") + ` SET user_id = -user_id`,
		`DELETE FROM ` + q("signin_states"),
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	for old, id := range newIDs {
		if _, err := tx.Exec(ctx, `UPDATE `+q("user_subjects")+` SET user_id = $2 WHERE user_id = $1`, -old, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM `+q("users")); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO `+q("audit_events")+` (actor, action, detail) VALUES ('operator', $1, $2)`,
		store.ActionPeopleMerged, fmt.Sprintf("moved:%d one:%d digest:%s", moved, one, plan.Digest))
	return err
}

// groupsNote is a person's groups for a line of the plan.
func groupsNote(g []string) string {
	if len(g) == 0 {
		return ""
	}
	return " (groups " + strings.Join(g, ",") + ")"
}

// newGroups is what of add have is not yet in, in add's order.
func newGroups(have, add []string) []string {
	var out []string
	for _, g := range add {
		if !slices.Contains(have, g) && !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}
