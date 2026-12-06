package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/evidence"
)

// listFlag is a flag that may be given several times, each value possibly a
// comma-separated list.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			*l = append(*l, x)
		}
	}
	return nil
}

// verifyExportArgs are -verify-export's companions.
type verifyExportArgs struct {
	trust, heads    listFlag
	previous        string
	allowUnanchored bool
}

// runVerifyExport checks an evidence pack offline (Phase 43): no server, no
// environment, no key but the ones named. It prints every check and reports
// whether all passed.
func runVerifyExport(path string, a verifyExportArgs, out io.Writer) (bool, error) {
	file, err := os.ReadFile(path) // #nosec G304 -- the operator names the file to check
	if err != nil {
		return false, err
	}
	opt := evidence.Options{Trust: a.trust, AllowUnanchored: a.allowUnanchored}
	for _, h := range a.heads {
		head, err := readHead(h)
		if err != nil {
			return false, fmt.Errorf("-head %s: %w", h, err)
		}
		opt.Heads = append(opt.Heads, head)
	}
	if a.previous != "" {
		if opt.Previous, err = os.ReadFile(a.previous); err != nil {
			return false, fmt.Errorf("-previous: %w", err)
		}
	}
	r, err := evidence.Verify(file, opt)
	if err != nil {
		return false, err
	}
	b := r.Body
	fmt.Fprintf(out, "evidence pack %s\n  %s, period %s to %s, produced %s by %s (pamvmcp %s)\n", path, evidence.Format,
		b.From.Format(time.RFC3339Nano), b.To.Format(time.RFC3339Nano), b.GeneratedAt.Format(time.RFC3339), b.GeneratedBy, b.Version)
	for _, c := range r.Checks {
		mark := "ok  "
		if !c.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(out, "  %s  %-16s %s\n", mark, c.Name, c.Detail)
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(out, "  warn  %s\n", w)
	}
	p := b.Posture
	fmt.Fprintf(out, "  posture at %s: agents %d active, %d suspended, %d retired; grants %d standing, %d time-bound; review coverage %.0f%% (%d open); targets %d disabled\n",
		p.At.Format(time.RFC3339), p.Agents.Active, p.Agents.Suspended, p.Agents.Retired, p.Grants.Standing, p.Grants.TimeBound, 100*p.Reviews.Coverage, p.Reviews.Open, p.TargetsDisabled)
	if !r.OK {
		failed := 0
		for _, c := range r.Checks {
			if !c.OK {
				failed++
			}
		}
		fmt.Fprintf(out, "NOT VERIFIED: %d check(s) failed\n", failed)
		return false, nil
	}
	fmt.Fprintf(out, "VERIFIED: %d chain rows (ids %d to %d), %d arguments, %d trail rows; signed by kid %s\n",
		r.ChainRows, r.FirstID, r.LastID, r.Arguments, r.TrailRows, r.SignerKID)
	return true, nil
}

// readHead reads an archived head: the body of GET /api/audit/head, or the
// signed head alone.
func readHead(path string) (auditchain.SignedHead, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
	if err != nil {
		return auditchain.SignedHead{}, err
	}
	var wrapped struct {
		Head *auditchain.SignedHead `json:"head"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Head != nil {
		return *wrapped.Head, nil
	}
	var h auditchain.SignedHead
	if err := json.Unmarshal(raw, &h); err != nil || h.Sig == "" {
		return auditchain.SignedHead{}, fmt.Errorf("not a signed head")
	}
	return h, nil
}
