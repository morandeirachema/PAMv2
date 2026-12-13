package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/evidence"
)

// maxPackRows bounds the rows of one pack, as the agent broker's export does;
// a longer period is refused, to be asked for in shorter ones.
const maxPackRows = 50_000

// packPage is how many rows a pack's period scan reads per store round trip.
const packPage = 1000

var packArgsRE = regexp.MustCompile(`\bargs_sha256:([0-9a-f]{64})\b`)

// exportPack is GET /api/audit/export?format=pack (PAMv2's Phase 6): the one
// trail's rows of the period, and of the scope when actor or action is given,
// as an evidence pack signed by the trail's signer, which pam-server
// -verify-export checks offline. The arguments behind an
// agent's calls stay in the agent broker's store: their digests are listed as
// not resolved here.
func (s *Server) exportPack(w http.ResponseWriter, r *http.Request, since, until time.Time) {
	ctx := r.Context()
	if s.trail == nil {
		writeError(w, http.StatusNotImplemented, "the audit trail is not chained")
		return
	}
	q := r.URL.Query()
	var scope *evidence.Scope
	if q.Get("actor") != "" || q.Get("action") != "" {
		scope = &evidence.Scope{Actor: q.Get("actor"), Action: q.Get("action")}
	}
	lineage, err := s.signers.Sync(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "signer state unreadable")
		return
	}
	verified, err := s.trail.Verify(ctx, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	rows := []evidence.ChainRow{}
	missing := []string{}
	seen := map[string]bool{}
	var after int64
	for {
		page, err := s.store.ListChainBetween(ctx, since, until, after, packPage)
		if err != nil {
			storeError(w, err)
			return
		}
		for _, ev := range page {
			after = ev.ID
			if !scope.In(ev.Actor, ev.Action) {
				continue
			}
			if len(rows) == maxPackRows {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the period holds more than %d rows; export it in shorter periods", maxPackRows))
				return
			}
			rows = append(rows, evidence.RowOf(ev))
			for _, m := range packArgsRE.FindAllStringSubmatch(ev.Detail, -1) {
				if !seen[m[1]] {
					seen[m[1]] = true
					missing = append(missing, m[1])
				}
			}
		}
		if len(page) < packPage {
			break
		}
	}
	head, err := s.trail.Head(ctx)
	if err != nil {
		storeError(w, err)
		return
	}
	file, digest, err := s.sealPack(ctx, rows, missing, since, until, head, lineage, verified, scope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the pack could not be sealed")
		return
	}
	// The export is on the record before it leaves (PAMv2's Phase 6).
	if !s.mustAudit(w, ctx, "audit.export", fmt.Sprintf("events:%d format:pack since:%s until:%s actor:%q action:%q sha256:%s",
		len(rows), since.Format(time.RFC3339), until.Format(time.RFC3339), q.Get("actor"), q.Get("action"), digest)) {
		return
	}
	w.Header().Set("X-PAM-Export-SHA256", digest)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=pamv2-audit-pack.json")
	_, _ = w.Write(file) // #nosec G705 -- a signed JSON evidence pack, served as an attachment with Content-Type application/json
}

// sealPack seals rows of the one trail as an evidence pack signed by the
// trail's signer, with head as its head, and returns it with its SHA-256: the
// export's, and a retention cut's archive (PAMv2's Phase 17).
func (s *Server) sealPack(ctx context.Context, rows []evidence.ChainRow, missing []string, since, until time.Time, head auditchain.SignedHead,
	lineage []auditchain.LineageEntry, verified auditchain.VerifyResult, scope *evidence.Scope) ([]byte, string, error) {
	body := evidence.Body{GeneratedAt: time.Now().UTC(), GeneratedBy: actorFrom(ctx), Version: "pam-server", From: since, To: until,
		Chain: evidence.Chain{Rows: rows, Verified: verified}, Arguments: map[string]json.RawMessage{}, ArgumentsMissing: missing,
		Trail: evidence.Trail{Rows: []evidence.TrailRow{}}, Head: head, Lineage: lineage,
		Posture: evidence.Posture{At: time.Now().UTC()}, Scope: scope}
	file, _, err := evidence.Seal(body, s.trail.SignEvidence)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(file)
	return file, hex.EncodeToString(sum[:]), nil
}
