package main

import (
	"io"

	"github.com/morandeirachema/pamv2/internal/evidence"
)

// The offline check is evidence.CheckFile since PAMv2's Phase 6, which
// pam-server -verify-export runs too; these are its flags here.

type listFlag = evidence.ListFlag

// verifyExportArgs are -verify-export's companion flags.
type verifyExportArgs struct {
	trust, heads    listFlag
	previous        string
	allowUnanchored bool
}

// runVerifyExport checks a pack offline and writes the report; it reports
// whether the pack verified.
func runVerifyExport(path string, a verifyExportArgs, out io.Writer) (bool, error) {
	return evidence.CheckFile(path, evidence.FileArgs{Trust: a.trust, Heads: a.heads, Previous: a.previous, AllowUnanchored: a.allowUnanchored}, out)
}
