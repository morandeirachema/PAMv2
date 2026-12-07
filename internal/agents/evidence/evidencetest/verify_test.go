package evidencetest_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/evidence/evidencetest"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/evidence"
)

// record builds a period with calls, trail rows and a signer rotation in the
// middle, and returns the builder with the period's bounds.
func record(t *testing.T) (*evidencetest.Builder, time.Time, time.Time) {
	b := evidencetest.New(t)
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "uptime"})
	from := b.Mark()
	b.Call("bot", "db_query", map[string]any{"target": "billing", "sql": "SELECT 1"})
	b.Audit("admin", "grant.create", "target:web-01 agent:bot")
	b.Row("bot", store.ActionToolCallExecuted, "call:x tool:db_query")
	b.Rotate()
	b.Call("bot", "http_call", map[string]any{"target": "crm", "method": "GET", "path": "/v1/items"})
	b.Audit("admin", store.ActionReviewCertified, "kind:grant_standing id:3")
	to := b.Mark()
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "df -h"})
	return b, from, to
}

func verify(t *testing.T, file []byte, opt evidence.Options) *evidence.Report {
	t.Helper()
	r, err := evidence.Verify(file, opt)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func failed(r *evidence.Report) []string {
	var out []string
	for _, c := range r.Checks {
		if !c.OK {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return out
}

func wantFail(t *testing.T, r *evidence.Report, check string) {
	t.Helper()
	if r.OK {
		t.Fatalf("verified, want %s to fail", check)
	}
	for _, c := range r.Checks {
		if c.Name == check && !c.OK {
			return
		}
	}
	t.Fatalf("want %s to fail; failed: %v", check, failed(r))
}

// rewrite changes the signed body without re-signing it.
func rewrite(t *testing.T, file []byte, edit func(*evidence.Body)) []byte {
	t.Helper()
	var f evidence.File
	if err := json.Unmarshal(file, &f); err != nil {
		t.Fatal(err)
	}
	var b evidence.Body
	if err := json.Unmarshal(f.Body, &b); err != nil {
		t.Fatal(err)
	}
	edit(&b)
	f.Body, _ = json.Marshal(b)
	out, _ := json.Marshal(f)
	return out
}

// TestVerifyPack: a pack the signer produced verifies when a trusted key
// anchors it, through a rotation inside its period.
func TestVerifyPack(t *testing.T) {
	b, from, to := record(t)
	file := b.Seal(from, to, nil)
	r := verify(t, file, evidence.Options{Trust: []string{b.Root()}})
	if !r.OK || !r.Anchored {
		t.Fatalf("failed: %v", failed(r))
	}
	// Six chain rows: the call, the execution, the hand-over, the call after
	// it; the row before from and the one after to are outside.
	if r.ChainRows != 4 || r.TrailRows != 2 || r.Arguments != 2 || r.SignerKID != b.Lineage[1].KID || r.RootKID != b.Lineage[0].KID {
		t.Fatalf("report: %+v", r)
	}
	var rotation bool
	for _, c := range r.Checks {
		rotation = rotation || (c.Name == "signer-rotation" && c.OK)
	}
	if !rotation {
		t.Fatalf("the rotation inside the period was not checked: %+v", r.Checks)
	}
	// The kid anchors as the key does; so does an archived head.
	if r := verify(t, file, evidence.Options{Trust: []string{b.Lineage[0].KID}}); !r.OK {
		t.Fatalf("by kid: %v", failed(r))
	}
	head := r.Body.Head
	if r := verify(t, file, evidence.Options{Heads: []auditchain.SignedHead{head}}); !r.OK || !r.Anchored {
		t.Fatalf("by head: %v", failed(r))
	}
	// Nothing anchors it: refused, unless asked to accept that, with a warning.
	wantFail(t, verify(t, file, evidence.Options{}), "trust")
	wantFail(t, verify(t, file, evidence.Options{Trust: []string{strings.Repeat("ab", 32)}}), "trust")
	if r := verify(t, file, evidence.Options{AllowUnanchored: true}); !r.OK || r.Anchored || len(r.Warnings) == 0 {
		t.Fatalf("unanchored: %+v", r)
	}
}

// TestVerifyPackTampered: every way of altering a pack is caught.
func TestVerifyPackTampered(t *testing.T) {
	b, from, to := record(t)
	file := b.Seal(from, to, nil)
	trust := evidence.Options{Trust: []string{b.Root()}}

	// The body changed after signing: a detail, a trail row, the posture.
	wantFail(t, verify(t, rewrite(t, file, func(x *evidence.Body) { x.Chain.Rows[1].Detail = "call:x tool:ssh_exec" }), trust), "signature")
	wantFail(t, verify(t, rewrite(t, file, func(x *evidence.Body) { x.Trail.Rows = x.Trail.Rows[1:] }), trust), "signature")
	wantFail(t, verify(t, rewrite(t, file, func(x *evidence.Body) { x.Posture.Grants.Standing = 99 }), trust), "signature")
	// Pretty-printed to be read, it still verifies: whitespace is not
	// evidence. A value spelled differently is a change.
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, file, "", "  ")
	if r := verify(t, pretty.Bytes(), trust); !r.OK {
		t.Fatalf("pretty-printed: %v", failed(r))
	}
	respelled := bytes.Replace(file, []byte(`"actor":"bot"`), []byte(`"actor":"b\u006ft"`), 1)
	if bytes.Equal(respelled, file) {
		t.Fatal("nothing respelled")
	}
	wantFail(t, verify(t, respelled, trust), "signature")

	// A pack another key produced: self-consistent, anchored by nothing the
	// verifier trusts.
	forger := evidencetest.New(t)
	forger.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "uptime"})
	forged := forger.Seal(from.Add(-time.Hour), time.Now().UTC(), nil)
	wantFail(t, verify(t, forged, trust), "trust")
	// Nor does a head the forger archived anchor it against the real root.
	wantFail(t, verify(t, forged, evidence.Options{Trust: []string{b.Root()}, Heads: []auditchain.SignedHead{verify(t, file, trust).Body.Head}}), "trust")

	// The signer lied (re-sealed by the real key): what it cannot hide.
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) {
		x.Chain.Rows = append(x.Chain.Rows[:1], x.Chain.Rows[2:]...) // a row left out
	}), trust), "chain")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) {
		for h := range x.Arguments {
			x.Arguments[h] = json.RawMessage(`{"target":"web-01","command":"rm -rf /"}`)
		}
	}), trust), "arguments")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) {
		for h := range x.Arguments {
			delete(x.Arguments, h)
		}
	}), trust), "arguments")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) { x.Chain.Verified.OK = false; x.Chain.Verified.BrokeAtID = 7 }), trust), "chain-verified")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) { x.From = time.Now().UTC() }), trust), "chain")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) { x.To = from.Add(time.Millisecond) }), trust), "trail")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) { x.Head.LastID = 1 }), trust), "head")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) { x.Lineage[1].Handover = x.Lineage[0].Handover }), trust), "lineage")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) { x.Lineage = x.Lineage[:1] }), trust), "signature")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) {
		for i := range x.Chain.Rows {
			if x.Chain.Rows[i].Action == store.ActionSignerRotated {
				x.Chain.Rows[i].Detail = "kid:0000000000000000 renamed"
			}
		}
	}), trust), "signer-rotation")

	// A digest the server could not resolve is a warning, not a failure.
	r := verify(t, b.Seal(from, to, func(x *evidence.Body) {
		for h := range x.Arguments {
			delete(x.Arguments, h)
			x.ArgumentsMissing = append(x.ArgumentsMissing, h)
		}
	}), trust)
	if !r.OK || len(r.Warnings) != 2 {
		t.Fatalf("missing arguments: %v %v", failed(r), r.Warnings)
	}

	// Not a pack at all.
	for _, bad := range [][]byte{[]byte("{}"), []byte("nonsense"), []byte(`{"format":"pamvmcp-evidence/0","body":{},"signature":{}}`)} {
		if _, err := evidence.Verify(bad, trust); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

// TestVerifyArchivedHead: a head archived before the period's end must agree
// with the pack's row; one from a rewritten history does not.
func TestVerifyArchivedHead(t *testing.T) {
	b, from, _ := record(t)
	archived, _ := b.Chain.Head(t.Context())
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "uptime"})
	to := b.Mark()
	file := b.Seal(from, to, nil)
	r := verify(t, file, evidence.Options{Heads: []auditchain.SignedHead{archived}})
	if !r.OK || !r.Anchored {
		t.Fatalf("archived head: %v", failed(r))
	}
	found := false
	for _, c := range r.Checks {
		found = found || (c.Name == "archived-head" && c.OK && strings.Contains(c.Detail, "same HMAC"))
	}
	if !found {
		t.Fatalf("the archived head was not compared with its row: %+v", r.Checks)
	}
	// History rewritten after the head was archived: the row it names now
	// carries another HMAC.
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) {
		for i := range x.Chain.Rows {
			if x.Chain.Rows[i].ID == archived.LastID {
				x.Chain.Rows[i].HMAC = bytes.Repeat([]byte{7}, 32)
				if i+1 < len(x.Chain.Rows) {
					x.Chain.Rows[i+1].PrevHash = x.Chain.Rows[i].HMAC
				}
			}
		}
	}), evidence.Options{Trust: []string{b.Root()}, Heads: []auditchain.SignedHead{archived}}), "archived-head")
	// A head with a broken signature anchors nothing and fails.
	bad := archived
	bad.Head = hex.EncodeToString(bytes.Repeat([]byte{1}, 32))
	wantFail(t, verify(t, file, evidence.Options{Trust: []string{b.Root()}, Heads: []auditchain.SignedHead{bad}}), "archived-head")
}

// TestVerifyPrevious: adjacent packs link, so a row removed between them
// shows.
func TestVerifyPrevious(t *testing.T) {
	b, from, mid := record(t)
	first := b.Seal(from, mid, nil)
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "w"})
	to := b.Mark()
	second := b.Seal(mid, to, nil)
	trust := evidence.Options{Trust: []string{b.Root()}, Previous: first}
	r := verify(t, second, trust)
	if !r.OK {
		t.Fatalf("adjacent: %v", failed(r))
	}
	// The second pack starts one row late: the row between them is gone.
	wantFail(t, verify(t, b.Seal(mid, to, func(x *evidence.Body) { x.Chain.Rows = x.Chain.Rows[1:] }), trust), "previous")
	// A previous pack whose period runs past this one's start.
	late := b.Seal(from, to, nil)
	wantFail(t, verify(t, second, evidence.Options{Trust: []string{b.Root()}, Previous: late}), "previous")
	// Not adjacent: valid, no link required.
	gap := b.Seal(mid.Add(time.Millisecond), to, nil)
	if r := verify(t, gap, trust); !r.OK {
		t.Fatalf("gap: %v", failed(r))
	}
	// A previous pack that does not verify.
	wantFail(t, verify(t, second, evidence.Options{Trust: []string{b.Root()}, Previous: rewrite(t, first, func(x *evidence.Body) { x.GeneratedBy = "mallory" })}), "previous")
}

// TestVerifyPackAcrossTheJoin: where the agent broker's chain joined the
// server's one trail (PAMv2's Phase 6), the joining row's prev_hash is the
// trail's row before it, which no pack carries, and the row before it in a
// pack is the agent broker's last; the joining row names that row's id and
// HMAC, and the link holds through it, inside a pack and between two. A
// joining row that names another HMAC breaks both.
func TestVerifyPackAcrossTheJoin(t *testing.T) {
	b := evidencetest.New(t)
	from := b.Mark()
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "uptime"})
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "w"})
	mid := b.Mark()
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "df -h"})
	to := b.Mark()
	trust := evidence.Options{Trust: []string{b.Root()}}

	// joined appends a joining row naming the pack's last row (or another
	// HMAC) and a trail row linked to it.
	joined := func(named func(last evidence.ChainRow) []byte) func(*evidence.Body) {
		return func(x *evidence.Body) {
			last := x.Chain.Rows[len(x.Chain.Rows)-1]
			j := evidence.ChainRow{ID: last.ID + 100, TS: last.TS, Actor: "system", Action: auditchain.JoinedAction,
				Detail:   "broker_audit_before:1 " + auditchain.JoinField(last.ID, named(last)) + " kid:k sig:s",
				PrevHash: bytes.Repeat([]byte{7}, 32), HMAC: bytes.Repeat([]byte{8}, 32)}
			k := evidence.ChainRow{ID: j.ID + 1, TS: last.TS, Actor: "bot", Action: store.ActionToolCallExecuted, Detail: "tool:ssh_exec",
				PrevHash: j.HMAC, HMAC: bytes.Repeat([]byte{9}, 32)}
			x.Chain.Rows = append(x.Chain.Rows, j, k)
			x.Chain.Verified.Count += 2
			x.Head = headAt(t, b, k)
		}
	}
	itsHMAC := func(last evidence.ChainRow) []byte { return last.HMAC }
	another := func(evidence.ChainRow) []byte { return bytes.Repeat([]byte{1}, 32) }
	if r := verify(t, b.Seal(from, mid, joined(itsHMAC)), trust); !r.OK {
		t.Fatalf("a pack across the join: %v", failed(r))
	}
	wantFail(t, verify(t, b.Seal(from, mid, joined(another)), trust), "chain")

	// Between two packs: the second begins with the joining row.
	first := b.Seal(from, mid, nil)
	startsAtJoin := func(named func(last evidence.ChainRow) []byte) func(*evidence.Body) {
		return func(x *evidence.Body) {
			var f evidence.File
			var pb evidence.Body
			if err := json.Unmarshal(first, &f); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(f.Body, &pb); err != nil {
				t.Fatal(err)
			}
			last := pb.Chain.Rows[len(pb.Chain.Rows)-1]
			j := evidence.ChainRow{ID: last.ID + 100, TS: x.Chain.Rows[0].TS, Actor: "system", Action: auditchain.JoinedAction,
				Detail:   "broker_audit_before:1 " + auditchain.JoinField(last.ID, named(last)) + " kid:k sig:s",
				PrevHash: bytes.Repeat([]byte{7}, 32), HMAC: bytes.Repeat([]byte{8}, 32)}
			x.Chain.Rows = []evidence.ChainRow{j}
			x.Head = headAt(t, b, j)
		}
	}
	prev := evidence.Options{Trust: []string{b.Root()}, Previous: first}
	if r := verify(t, b.Seal(mid, to, startsAtJoin(itsHMAC)), prev); !r.OK {
		t.Fatalf("a pack that begins at the join: %v", failed(r))
	}
	wantFail(t, verify(t, b.Seal(mid, to, startsAtJoin(another)), prev), "previous")
}

// headAt is a head signed by the pack's signer naming row: in an export
// across the join the head is the one trail's, at or after its last row.
func headAt(t *testing.T, b *evidencetest.Builder, row evidence.ChainRow) auditchain.SignedHead {
	t.Helper()
	h, err := b.Chain.HeadOf(context.Background(), oneRow{store.ChainEvent{ID: row.ID, HMAC: row.HMAC}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// oneRow is a chain store holding one row, its head.
type oneRow struct{ ev store.ChainEvent }

func (o oneRow) AppendChainLinked(context.Context, func(*store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	return store.ChainEvent{}, errors.New("read only")
}
func (o oneRow) ListChainAfter(context.Context, int64, int) ([]store.ChainEvent, error) {
	return []store.ChainEvent{o.ev}, nil
}
func (o oneRow) GetChainHead(context.Context) (*store.ChainEvent, error) { return &o.ev, nil }

// TestVerifyScopedPack: a scoped pack (PAMv2's Phase 6) is a selection of
// the period's rows: it verifies without links between them, and fails when
// a row lies outside its scope or the rows are out of order.
func TestVerifyScopedPack(t *testing.T) {
	b := evidencetest.New(t)
	from := b.Mark()
	b.Call("bot", "ssh_exec", map[string]any{"target": "web-01", "command": "uptime"})
	b.Row("bot", store.ActionToolCallExecuted, "call:x tool:ssh_exec")
	b.Call("bot", "db_query", map[string]any{"target": "billing", "sql": "SELECT 1"})
	to := b.Mark()
	trust := evidence.Options{Trust: []string{b.Root()}}
	scoped := func(keep func(evidence.ChainRow) bool) func(*evidence.Body) {
		return func(x *evidence.Body) {
			x.Scope = &evidence.Scope{Action: store.ActionToolCallRequested}
			var sel []evidence.ChainRow
			for _, row := range x.Chain.Rows {
				if keep(row) {
					sel = append(sel, row)
				}
			}
			x.Chain.Rows = sel
		}
	}
	executed := func(row evidence.ChainRow) bool { return row.Action == store.ActionToolCallRequested }
	r := verify(t, b.Seal(from, to, scoped(executed)), trust)
	if !r.OK || r.ChainRows != 2 {
		t.Fatalf("a scoped pack: %v (%d rows)", failed(r), r.ChainRows)
	}
	wantFail(t, verify(t, b.Seal(from, to, scoped(func(evidence.ChainRow) bool { return true })), trust), "chain")
	wantFail(t, verify(t, b.Seal(from, to, func(x *evidence.Body) {
		scoped(executed)(x)
		x.Chain.Rows[0], x.Chain.Rows[1] = x.Chain.Rows[1], x.Chain.Rows[0]
	}), trust), "chain")
}
