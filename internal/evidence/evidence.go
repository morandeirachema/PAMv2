// Package evidence is the evidence pack (Phase 43): one file an auditor takes
// away and checks with nothing but a key they already trust. A pack holds a
// period of the record, the chain rows with their links, the full arguments
// behind them, the primary trail, the chain's signed head and the signer
// lineage, plus a posture snapshot, and is signed by the head signer in force
// when it was produced.
//
// The chain's HMAC key never leaves the server, so a verifier cannot recompute
// a row's HMAC. What it can check: the signature over the pack's exact bytes,
// the lineage from a trusted key to the signer, that every row in the period
// links to the one before it (no row was left out), that the head and any head
// archived out of band agree with the rows, that each call's arguments hash to
// the digest the chain carries, that the trail and the chain stay inside the
// period, and that a pack continues the one before it. The server's own walk of
// every HMAC at export time travels in the signed body.
package evidence

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// Format names this layout; a verifier refuses any other.
const Format = "pamvmcp-evidence/1"

// File is a pack as written: the body and the signature over its compact
// form. Whitespace outside strings may change (a pack pretty-printed to be read
// still verifies); any other change to the body breaks the signature.
type File struct {
	Format    string          `json:"format"`
	Body      json.RawMessage `json:"body"`
	Signature Signature       `json:"signature"`
}

// Signature is the head signer's over the body (auditchain.SignEvidence).
type Signature struct {
	Alg string `json:"alg"` // ed25519
	KID string `json:"kid"`
	Sig string `json:"sig"`
}

// Body is what a pack attests.
type Body struct {
	GeneratedAt time.Time `json:"generated_at"`
	GeneratedBy string    `json:"generated_by"`
	Version     string    `json:"version"`
	// From and To bound the period, [From, To).
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Chain Chain     `json:"chain"`
	// Arguments are the full arguments of every call the period's chain rows
	// name, by the args_sha256 they carry, canonical JSON.
	Arguments map[string]json.RawMessage `json:"arguments"`
	// ArgumentsMissing are digests the chain names that the store could not
	// resolve. Three kinds of row carry one by design, because the call was
	// refused before its arguments were stored: a malformed tool name, a
	// kill-switch stop, and arguments over the cap (gap G52); rows older than
	// gap G1's fix carry no stored arguments either. Any other row listed
	// here names arguments the store held and no longer does.
	ArgumentsMissing []string `json:"arguments_missing,omitempty"`
	Trail            Trail    `json:"trail"`
	// Head is the chain's signed head when the pack was produced.
	Head    auditchain.SignedHead     `json:"head"`
	Lineage []auditchain.LineageEntry `json:"lineage"`
	Posture Posture                   `json:"posture"`
	// Scope, when set, makes the chain rows a selection (PAMv2's Phase 6): the
	// period's rows of one actor, of one action, or both, as the server's
	// scoped export took them. Selected rows are not contiguous, so their
	// links are not checked: the signature vouches for the selection.
	Scope *Scope `json:"scope,omitempty"`
}

// Chain is the period's chain rows, contiguous by id, and the server's own
// verification of every HMAC of the whole chain at export time.
type Chain struct {
	Rows     []ChainRow              `json:"rows"`
	Verified auditchain.VerifyResult `json:"verified"`
}

// ChainRow is a chain row with its link to the one before it.
type ChainRow struct {
	ID         int64     `json:"id"`
	TS         time.Time `json:"ts"`
	Actor      string    `json:"actor"`
	OnBehalfOf string    `json:"on_behalf_of"`
	Action     string    `json:"action"`
	Detail     string    `json:"detail"`
	Scope      string    `json:"scope"`
	SessionID  string    `json:"session_id,omitempty"`
	Client     string    `json:"client,omitempty"`
	PrevHash   []byte    `json:"prev_hash"`
	HMAC       []byte    `json:"hmac"`
}

// RowOf converts a store row.
func RowOf(ev auditchain.Event) ChainRow {
	return ChainRow{ID: ev.ID, TS: ev.TS, Actor: ev.Actor, OnBehalfOf: ev.OnBehalfOf, Action: ev.Action, Detail: ev.Detail,
		Scope: ev.Scope, SessionID: ev.SessionID, Client: ev.Client, PrevHash: ev.PrevHash, HMAC: ev.HMAC}
}

// Scope is a scoped pack's selection.
type Scope struct {
	Actor  string `json:"actor,omitempty"`
	Action string `json:"action,omitempty"`
}

// In reports whether a row is in the scope, as the server's export scopes:
// the action exactly, the actor as a part of the name, ignoring case.
func (s *Scope) In(actor, action string) bool {
	if s == nil {
		return true
	}
	return (s.Action == "" || s.Action == action) &&
		(s.Actor == "" || strings.Contains(strings.ToLower(actor), strings.ToLower(s.Actor)))
}

// TrailRow is one primary-trail row as a pack carries it: the agent broker's
// audit row, whose JSON the pack format fixed (PAMvMCP Phase 43).
type TrailRow struct {
	ID     int64     `json:"id"`
	TS     time.Time `json:"ts"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}

// actionSignerRotated is the chain row a signer rotation writes.
const actionSignerRotated = "audit.signer_rotated"

// Trail is the period's primary-trail rows.
type Trail struct {
	Rows []TrailRow `json:"rows"`
}

// Posture is the inventory's standing at one moment.
type Posture struct {
	At      time.Time      `json:"at"`
	Agents  AgentPosture   `json:"agents"`
	Grants  GrantPosture   `json:"grants"`
	Reviews ReviewPosture  `json:"reviews"`
	Targets map[string]int `json:"targets_by_kind"`
	// TargetsDisabled counts the targets a human has stopped (Phase 46): they
	// are counted in Targets and reach nothing while the stop holds.
	TargetsDisabled int `json:"targets_disabled"`
}

// AgentPosture counts agents by status (store.AgentKey.Status).
type AgentPosture struct {
	Total     int `json:"total"`
	Active    int `json:"active"`
	Suspended int `json:"suspended"`
	Retired   int `json:"retired"`
	// WorkloadBound counts active agents that authenticate with a workload
	// identity instead of a key (Phase 26); KeysWithoutExpiry active agents
	// holding a key that never expires.
	WorkloadBound     int `json:"workload_bound"`
	KeysWithoutExpiry int `json:"keys_without_expiry"`
}

// GrantPosture sets standing privilege against time-bound access.
type GrantPosture struct {
	// Live grants count; Standing have no expiry, TimeBound do (Phase 23).
	Live      int `json:"live"`
	Standing  int `json:"standing"`
	TimeBound int `json:"time_bound"`
	// Lapsed are past their expiry and not yet swept; they reach nothing.
	Lapsed int `json:"lapsed"`
	// StandingShare is Standing / Live (0 with no live grant).
	StandingShare float64 `json:"standing_share"`
	// StandingByEnvironment counts standing grants by the holder's recorded
	// environment ("" when none was recorded).
	StandingByEnvironment map[string]int `json:"standing_by_environment"`
}

// ReviewPosture is access-review coverage (Phase 25): every finding is either
// open or certified for its period.
type ReviewPosture struct {
	Open      int `json:"open"`
	Certified int `json:"certified"`
	// Coverage is Certified / (Open + Certified); 1 when nothing is to review.
	Coverage float64                `json:"coverage"`
	ByKind   map[string]ReviewCount `json:"by_kind"`
}

// ReviewCount is one finding kind's split.
type ReviewCount struct {
	Open      int `json:"open"`
	Certified int `json:"certified"`
}

// Seal encodes body, signs its exact bytes with sign (the chain's
// SignEvidence) and returns the file and the body's SHA-256, which the trail
// records so a file can be matched to the export that produced it.
func Seal(body Body, sign func([]byte) (kid, sig string)) (file []byte, digest string, err error) {
	raw, err := encode(body)
	if err != nil {
		return nil, "", err
	}
	kid, sig := sign(raw)
	out, err := encode(File{Format: Format, Body: raw, Signature: Signature{Alg: "ed25519", KID: kid, Sig: sig}})
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return out, hex.EncodeToString(sum[:]), nil
}

// encode is compact JSON without HTML escaping, so the body's bytes are what
// a pretty-printer writes back once its whitespace is taken out (and the
// outer encoding never re-escapes the body it carries).
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Options are what the verifier brings from outside the pack.
type Options struct {
	// Trust lists keys the verifier already trusts: a hex ed25519 public key
	// (64 characters) or a kid (16). The pack is anchored when its lineage
	// holds one, since each later key was endorsed by the one before it.
	Trust []string
	// Heads are signed heads archived out of band (GET /api/audit/head); one
	// whose signature verifies under a lineage key also anchors the pack, and
	// one inside the period must agree with the row it names.
	Heads []auditchain.SignedHead
	// Previous is the pack before this one; this pack's first row must link to
	// its last.
	Previous []byte
	// AllowUnanchored accepts a pack nothing anchors: it is then only shown to
	// be consistent with itself.
	AllowUnanchored bool
}

// Check is one verification step.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Report is the outcome.
type Report struct {
	OK        bool      `json:"ok"`
	Anchored  bool      `json:"anchored"`
	Checks    []Check   `json:"checks"`
	Warnings  []string  `json:"warnings,omitempty"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	ChainRows int       `json:"chain_rows"`
	FirstID   int64     `json:"first_id"`
	LastID    int64     `json:"last_id"`
	TrailRows int       `json:"trail_rows"`
	Arguments int       `json:"arguments"`
	SignerKID string    `json:"signer_kid"`
	RootKID   string    `json:"root_kid"`
	Body      *Body     `json:"-"`
}

func (r *Report) check(name string, ok bool, format string, a ...any) bool {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: fmt.Sprintf(format, a...)})
	if !ok {
		r.OK = false
	}
	return ok
}

// argsRE finds the digest a chain row names.
var argsRE = regexp.MustCompile(`\bargs_sha256:([0-9a-f]{64})\b`)

// open decodes a pack and checks its signature against its own lineage.
func open(file []byte) (*File, *Body, map[string]ed25519.PublicKey, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(file))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, nil, nil, fmt.Errorf("not an evidence pack: %w", err)
	}
	if f.Format != Format {
		return nil, nil, nil, fmt.Errorf("format %q is not %q", f.Format, Format)
	}
	// The signature covers the compact body; whitespace is not evidence.
	var compact bytes.Buffer
	if err := json.Compact(&compact, f.Body); err != nil {
		return nil, nil, nil, fmt.Errorf("the body is not JSON: %w", err)
	}
	f.Body = compact.Bytes()
	var b Body
	bd := json.NewDecoder(bytes.NewReader(f.Body))
	bd.DisallowUnknownFields()
	if err := bd.Decode(&b); err != nil {
		return nil, nil, nil, fmt.Errorf("the body does not decode: %w", err)
	}
	keys, err := auditchain.VerifyLineage(b.Lineage)
	if err != nil {
		return &f, &b, nil, err
	}
	return &f, &b, keys, nil
}

// Verify checks a pack. A Report with OK false names every failing check;
// an error means the file could not be read as a pack at all.
func Verify(file []byte, opt Options) (*Report, error) {
	f, b, keys, err := open(file)
	if f == nil {
		return nil, err
	}
	r := &Report{OK: true, Body: b, From: b.From, To: b.To, ChainRows: len(b.Chain.Rows), TrailRows: len(b.Trail.Rows),
		Arguments: len(b.Arguments), SignerKID: f.Signature.KID}
	if len(b.Lineage) > 0 {
		r.RootKID = b.Lineage[0].KID
	}

	// The lineage, then the signature by the signer it ends with.
	if !r.check("lineage", err == nil, "%s", lineageDetail(b.Lineage, err)) {
		r.check("signature", false, "no lineage to check it against")
		return r, nil
	}
	last := b.Lineage[len(b.Lineage)-1]
	switch {
	case f.Signature.Alg != "ed25519":
		r.check("signature", false, "algorithm %q", f.Signature.Alg)
	case f.Signature.KID != last.KID:
		r.check("signature", false, "signed by kid %s, but the lineage's signer in force is %s", f.Signature.KID, last.KID)
	case !auditchain.VerifyEvidence(keys[last.KID], f.Body, f.Signature.Sig):
		r.check("signature", false, "the signature does not verify under kid %s: the pack was altered", last.KID)
	default:
		r.check("signature", true, "the body is signed by kid %s, the lineage's signer in force", last.KID)
	}

	// Anchoring: a trusted key in the lineage, or an archived head one of its
	// keys signed.
	var anchor string
	for _, t := range opt.Trust {
		t = strings.ToLower(strings.TrimSpace(t))
		for _, e := range b.Lineage {
			if t == e.KID || t == strings.ToLower(e.PublicKey) {
				anchor = "trusted key " + e.KID
			}
		}
	}
	for _, h := range opt.Heads {
		if k, ok := keys[h.KID]; ok && auditchain.VerifyHead(k, h) && anchor == "" {
			anchor = fmt.Sprintf("archived head %d signed by kid %s", h.LastID, h.KID)
		}
	}
	r.Anchored = anchor != ""
	switch {
	case r.Anchored:
		r.check("trust", true, "anchored by %s; every later signer was endorsed by the one before it", anchor)
	case opt.AllowUnanchored:
		r.check("trust", true, "not anchored (accepted on request): the pack is only shown to be consistent with itself")
		r.Warnings = append(r.Warnings, fmt.Sprintf("nothing anchors this pack: compare root kid %s (public key %s) with a key or head archived out of band", r.RootKID, b.Lineage[0].PublicKey))
	default:
		r.check("trust", false, "nothing anchors this pack: pass -trust with a key or kid you archived (the root is kid %s), or -head with an archived head", r.RootKID)
	}

	verifyChain(r, b)
	verifyHead(r, b, keys)
	verifyArguments(r, b)
	verifyTrail(r, b)
	verifyArchivedHeads(r, b, keys, opt.Heads)
	if opt.Previous != nil {
		verifyPrevious(r, b, opt.Previous)
	}
	return r, nil
}

func lineageDetail(l []auditchain.LineageEntry, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%d signer(s) from root kid %s to kid %s, each endorsed by the one before it", len(l), l[0].KID, l[len(l)-1].KID)
}

// verifyChain: the rows are the period's, contiguous (each links to the one
// before it), and the server walked every HMAC of the chain when it exported.
func verifyChain(r *Report, b *Body) {
	if b.Scope != nil {
		verifySelection(r, b)
		return
	}
	rows := b.Chain.Rows
	v := b.Chain.Verified
	r.check("chain-verified", v.OK && v.Count >= int64(len(rows)), "the server recomputed %d HMACs at export: ok=%t broke_at_id=%d", v.Count, v.OK, v.BrokeAtID)
	if len(rows) == 0 {
		r.check("chain", true, "no chain row in the period")
		return
	}
	r.FirstID, r.LastID = rows[0].ID, rows[len(rows)-1].ID
	for i, row := range rows {
		if len(row.HMAC) != sha256.Size {
			r.check("chain", false, "row %d carries no HMAC", row.ID)
			return
		}
		if i == 0 {
			continue
		}
		if row.ID <= rows[i-1].ID {
			r.check("chain", false, "row %d follows row %d: the rows are out of order", row.ID, rows[i-1].ID)
			return
		}
		// A row links to the one before it, or, where this program's chain
		// joined the server's one trail (PAMv2's Phase 6), the joining row
		// names the row before it as its chain's head.
		if !bytes.Equal(row.PrevHash, rows[i-1].HMAC) && !auditchain.Joins(row.Action, row.Detail, rows[i-1].ID, rows[i-1].HMAC) {
			r.check("chain", false, "row %d does not link to row %d: a row between them is missing or was replaced", row.ID, rows[i-1].ID)
			return
		}
	}
	if rows[0].TS.Before(b.From) || !rows[len(rows)-1].TS.Before(b.To) {
		r.check("chain", false, "the first or last row lies outside the period")
		return
	}
	r.check("chain", true, "%d rows, ids %d–%d, each linked to the one before it", len(rows), r.FirstID, r.LastID)
	// A signer rotation inside the period is a chain row naming the key.
	for _, e := range b.Lineage[1:] {
		if e.FromID < r.FirstID || e.FromID > r.LastID {
			continue
		}
		i, found := rowAt(rows, e.FromID)
		ok := found && rows[i].Action == actionSignerRotated && strings.HasPrefix(rows[i].Detail, "kid:"+e.KID+" ") && strings.Contains(rows[i].Detail, " handover_sig:"+e.Handover)
		r.check("signer-rotation", ok, "lineage kid %s from row %d: %s", e.KID, e.FromID, map[bool]string{true: "the chain row hands over to it", false: "no matching audit.signer_rotated row"}[ok])
	}
}

// rowAt finds the row with id in rows, which are sorted by id.
func rowAt(rows []ChainRow, id int64) (int, bool) {
	return slices.BinarySearchFunc(rows, id, func(row ChainRow, id int64) int { return cmp.Compare(row.ID, id) })
}

// verifySelection checks a scoped pack's rows: each carries its HMAC, in
// order, inside the period and inside the scope. Their links are not
// checked: a selection leaves rows out by design.
func verifySelection(r *Report, b *Body) {
	rows := b.Chain.Rows
	v := b.Chain.Verified
	r.check("chain-verified", v.OK && v.Count >= int64(len(rows)), "the server recomputed %d HMACs at export: ok=%t broke_at_id=%d", v.Count, v.OK, v.BrokeAtID)
	sc := b.Scope
	if len(rows) == 0 {
		r.check("chain", true, "no row in the selection (actor %q, action %q)", sc.Actor, sc.Action)
		return
	}
	r.FirstID, r.LastID = rows[0].ID, rows[len(rows)-1].ID
	for i, row := range rows {
		switch {
		case len(row.HMAC) != sha256.Size:
			r.check("chain", false, "row %d carries no HMAC", row.ID)
			return
		case i > 0 && row.ID <= rows[i-1].ID:
			r.check("chain", false, "row %d follows row %d: the rows are out of order", row.ID, rows[i-1].ID)
			return
		case row.TS.Before(b.From) || !row.TS.Before(b.To):
			r.check("chain", false, "row %d lies outside the period", row.ID)
			return
		case !sc.In(row.Actor, row.Action):
			r.check("chain", false, "row %d (actor %q, action %q) is outside the scope", row.ID, row.Actor, row.Action)
			return
		}
	}
	r.check("chain", true, "a selection of %d rows (actor %q, action %q), ids %d–%d, in the period and the scope; links between selected rows are not checkable, and the signature vouches for the selection", len(rows), sc.Actor, sc.Action, r.FirstID, r.LastID)
}

// verifyHead: the head is signed by a lineage key and is not behind the rows;
// a period that reaches the head ends on the row the head names.
func verifyHead(r *Report, b *Body, keys map[string]ed25519.PublicKey) {
	h := b.Head
	k, ok := keys[h.KID]
	if !ok || !auditchain.VerifyHead(k, h) {
		r.check("head", false, "the head (row %d) is not signed by a key of the lineage", h.LastID)
		return
	}
	if h.LastID < r.LastID {
		r.check("head", false, "the head names row %d, behind the pack's last row %d", h.LastID, r.LastID)
		return
	}
	if h.LastID == r.LastID && r.ChainRows > 0 {
		if h.Head != hex.EncodeToString(b.Chain.Rows[len(b.Chain.Rows)-1].HMAC) {
			r.check("head", false, "the head names row %d with another HMAC than the pack's", h.LastID)
			return
		}
		r.check("head", true, "signed by kid %s; the pack ends on the head, row %d", h.KID, h.LastID)
		return
	}
	r.check("head", true, "signed by kid %s; the chain had reached row %d at export", h.KID, h.LastID)
}

// verifyArguments: every digest a row names is either in the pack and hashes
// to itself, or listed as missing.
func verifyArguments(r *Report, b *Body) {
	missing := map[string]bool{}
	for _, h := range b.ArgumentsMissing {
		missing[h] = true
	}
	refs, carried, bad := 0, 0, 0
	seen := map[string]bool{}
	for _, row := range b.Chain.Rows {
		for _, m := range argsRE.FindAllStringSubmatch(row.Detail, -1) {
			h := m[1]
			if seen[h] {
				continue
			}
			seen[h] = true
			refs++
			raw, ok := b.Arguments[h]
			switch {
			case !ok && missing[h]:
				r.Warnings = append(r.Warnings, fmt.Sprintf("row %d: the server held no arguments for digest %s", row.ID, h))
			case !ok:
				bad++
				r.check("arguments", false, "row %d names digest %s, which the pack neither carries nor lists as missing", row.ID, h)
			default:
				carried++
				var obj map[string]any
				if json.Unmarshal(raw, &obj) != nil {
					bad++
					r.check("arguments", false, "the arguments under %s are not a JSON object", h)
					continue
				}
				canon, _ := json.Marshal(obj)
				sum := sha256.Sum256(canon)
				if hex.EncodeToString(sum[:]) != h {
					bad++
					r.check("arguments", false, "the arguments under %s do not hash to it: they were altered", h)
				}
			}
		}
	}
	if bad == 0 {
		r.check("arguments", true, "%d digest(s) named by the rows; %d carried, each hashing to its digest; %d the server could not resolve", refs, carried, refs-carried)
	}
}

// verifyTrail: the trail rows are in order and inside the period.
func verifyTrail(r *Report, b *Body) {
	rows := b.Trail.Rows
	for i, ev := range rows {
		if ev.TS.Before(b.From) || !ev.TS.Before(b.To) {
			r.check("trail", false, "trail row %d lies outside the period", ev.ID)
			return
		}
		if i > 0 && ev.ID <= rows[i-1].ID {
			r.check("trail", false, "trail row %d follows row %d: out of order", ev.ID, rows[i-1].ID)
			return
		}
	}
	r.check("trail", true, "%d primary-trail rows inside the period, in order (the trail is not hash-chained: the pack's signature is what holds it)", len(rows))
}

// verifyArchivedHeads: a head archived out of band, inside the period, must
// name a row of the pack with the same HMAC.
func verifyArchivedHeads(r *Report, b *Body, keys map[string]ed25519.PublicKey, heads []auditchain.SignedHead) {
	for _, h := range heads {
		k, ok := keys[h.KID]
		if !ok || !auditchain.VerifyHead(k, h) {
			r.check("archived-head", false, "archived head %d is not signed by a key of this pack's lineage", h.LastID)
			continue
		}
		if r.ChainRows == 0 || h.LastID < r.FirstID || h.LastID > r.LastID {
			r.check("archived-head", true, "archived head %d (kid %s) is valid and outside the pack's rows", h.LastID, h.KID)
			continue
		}
		i, found := rowAt(b.Chain.Rows, h.LastID)
		if !found && b.Scope != nil {
			r.check("archived-head", true, "archived head %d (kid %s) is valid; its row is not in the selection", h.LastID, h.KID)
			continue
		}
		ok = found && hex.EncodeToString(b.Chain.Rows[i].HMAC) == h.Head
		r.check("archived-head", ok, "archived head %d (kid %s): %s", h.LastID, h.KID, map[bool]string{true: "the pack's row carries the same HMAC", false: "the pack's rows disagree with it: history was rewritten after it was archived"}[ok])
	}
}

// verifyPrevious: the previous pack verifies on its own signature and
// lineage, its lineage is where this one began, its period ends where this
// one starts, and this pack's first row links to its last.
func verifyPrevious(r *Report, b *Body, prev []byte) {
	if b.Scope != nil {
		r.Warnings = append(r.Warnings, "a scoped pack is a selection: it is not linked to the pack of the period before")
		return
	}
	pf, pb, pkeys, err := open(prev)
	if err != nil || pkeys == nil {
		r.check("previous", false, "the previous pack does not open: %v", err)
		return
	}
	plast := pb.Lineage[len(pb.Lineage)-1]
	if pf.Signature.KID != plast.KID || !auditchain.VerifyEvidence(pkeys[plast.KID], pf.Body, pf.Signature.Sig) {
		r.check("previous", false, "the previous pack's signature does not verify")
		return
	}
	if len(pb.Lineage) > len(b.Lineage) {
		r.check("previous", false, "the previous pack's lineage is longer than this one's")
		return
	}
	for i, e := range pb.Lineage {
		if b.Lineage[i].KID != e.KID {
			r.check("previous", false, "the lineages diverge at entry %d", i)
			return
		}
	}
	if pb.To.After(b.From) {
		r.check("previous", false, "the previous pack's period ends at %s, after this one starts", pb.To.Format(time.RFC3339))
		return
	}
	if !pb.To.Equal(b.From) {
		r.check("previous", true, "valid and earlier; the periods are not adjacent, so no link between them is required")
		return
	}
	if len(pb.Chain.Rows) == 0 || len(b.Chain.Rows) == 0 {
		r.check("previous", true, "valid and adjacent; one of the two has no chain row to link")
		return
	}
	pl := pb.Chain.Rows[len(pb.Chain.Rows)-1]
	first := b.Chain.Rows[0]
	if first.ID <= pl.ID {
		// Clocks of several replicas can put a row on either side of the
		// boundary in both packs; where they overlap, they must agree.
		n := 0
		for _, row := range b.Chain.Rows {
			if row.ID > pl.ID {
				break
			}
			i, found := rowAt(pb.Chain.Rows, row.ID)
			if !found || !bytes.Equal(pb.Chain.Rows[i].HMAC, row.HMAC) {
				r.check("previous", false, "row %d is in both packs' range but not identical in both", row.ID)
				return
			}
			n++
		}
		r.check("previous", true, "the packs overlap on %d identical row(s) at the boundary", n)
		return
	}
	if !bytes.Equal(first.PrevHash, pl.HMAC) && !auditchain.Joins(first.Action, first.Detail, pl.ID, pl.HMAC) {
		r.check("previous", false, "row %d does not link to the previous pack's last row %d: rows between the two packs are missing", first.ID, pl.ID)
		return
	}
	r.check("previous", true, "row %d links to the previous pack's last row %d: no row fell between the two periods", first.ID, pl.ID)
}

// TrailRows converts rows of the agent broker's audit shape (ID, TS, Actor,
// Action, Detail, in that order) for a pack.
func TrailRows[T ~struct {
	ID     int64     `json:"id"`
	TS     time.Time `json:"ts"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}](rows []T) []TrailRow {
	out := make([]TrailRow, len(rows))
	for i, r := range rows {
		out[i] = TrailRow(r)
	}
	return out
}
