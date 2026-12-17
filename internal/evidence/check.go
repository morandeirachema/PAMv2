package evidence

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// The offline check (CheckFile) behind pam-server -verify-export (both
// programs' since PAMv2's Phase 6, pam-server's alone since Phase 7): read a
// pack and what the operator archived, verify it, write the report.

// ListFlag is a repeatable, comma-separated flag value.
type ListFlag []string

// String implements flag.Value.
func (l *ListFlag) String() string { return strings.Join(*l, ",") }

// Set implements flag.Value.
func (l *ListFlag) Set(v string) error {
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			*l = append(*l, x)
		}
	}
	return nil
}

// FileArgs are the check's inputs: the keys or kids the operator trusts, the
// heads they archived (GET /api/audit/head), the pack of the period before,
// and whether a pack nothing anchors may pass. Read reads the pack, the heads
// and the previous pack by the names given; nil reads files (PAMv2's Phase 32
// reads an evidence bucket's objects with it too).
type FileArgs struct {
	Trust, Heads    []string
	Previous        string
	AllowUnanchored bool
	Read            func(path string) ([]byte, error)
}

func (a FileArgs) read(path string) ([]byte, error) {
	if a.Read != nil {
		return a.Read(path)
	}
	return os.ReadFile(path) // #nosec G304 -- the operator names the file to check
}

// CheckFile verifies the pack at path and writes the report to out; it reports
// whether the pack verified. An error is a file that could not be read.
func CheckFile(path string, a FileArgs, out io.Writer) (bool, error) {
	file, err := a.read(path)
	if err != nil {
		return false, err
	}
	opt := Options{Trust: a.Trust, AllowUnanchored: a.AllowUnanchored}
	for _, h := range a.Heads {
		raw, err := a.read(h)
		if err != nil {
			return false, fmt.Errorf("-head %s: %w", h, err)
		}
		head, err := ParseHead(raw)
		if err != nil {
			return false, fmt.Errorf("-head %s: %w", h, err)
		}
		opt.Heads = append(opt.Heads, head)
	}
	if a.Previous != "" {
		if opt.Previous, err = a.read(a.Previous); err != nil {
			return false, fmt.Errorf("-previous: %w", err)
		}
	}
	r, err := Verify(file, opt)
	if err != nil {
		return false, err
	}
	b := r.Body
	fmt.Fprintf(out, "evidence pack %s\n  %s, period %s to %s, produced %s by %s (version %s)\n", path, Format,
		b.From.Format(time.RFC3339Nano), b.To.Format(time.RFC3339Nano), b.GeneratedAt.Format(time.RFC3339), b.GeneratedBy, b.Version)
	if b.Scope != nil {
		fmt.Fprintf(out, "  scope: actor %q, action %q\n", b.Scope.Actor, b.Scope.Action)
	}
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

// ReadHead reads an archived head: the body of GET /api/audit/head, or the
// signed head alone.
func ReadHead(path string) (auditchain.SignedHead, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
	if err != nil {
		return auditchain.SignedHead{}, err
	}
	return ParseHead(raw)
}

// ParseHead is ReadHead of the bytes.
func ParseHead(raw []byte) (auditchain.SignedHead, error) {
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
