package auditchain

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"fmt"
)

// Reach is what a chain says of a head somebody kept outside it.
type Reach string

const (
	// Reached: the row the head names is in the chain, with the HMAC the head
	// names.
	Reached Reach = "reached"
	// ReachedCut: the row the head names was cut by retention behind an
	// anchor (PAMv2's Phase 17) and is rightly gone. When the anchor is the
	// very row the head names, it carries the same HMAC.
	ReachedCut Reach = "cut"
	// Unreached: the chain no longer holds the row the head names, or holds a
	// different row under its id. The tail the head vouched for is gone.
	Unreached Reach = "unreached"
)

// Reaches says whether this chain still reaches a signed head exported from
// it (PAMv2's Phase 25). The HMAC chain catches an edit, a reorder and a
// deletion in the middle; a deleted tail leaves a shorter chain that still
// verifies, and what catches it is a head kept where whoever deleted could
// not reach. Verify's floor compares ids only, which rows appended after the
// deletion pass again; this compares the row itself.
//
// It does not check the head's signature (VerifyHead does, against a key the
// caller trusts). It walks the chain only to answer ReachedCut: the anchor is
// believed only when Verify believes it, which is when a verified row of the
// chain names it. Until the review of 2026-12-16 it took the anchor's word,
// and whoever could write the database could delete the tail, set the anchor
// past it, and have every check say "cut".
func (c *Chain) Reaches(ctx context.Context, sh SignedHead) (Reach, string, error) {
	want, err := hex.DecodeString(sh.Head)
	if err != nil {
		return Unreached, "", fmt.Errorf("auditchain: the head's HMAC is not hex")
	}
	if sh.LastID <= 0 {
		// A head taken of an empty chain names no row: any chain reaches it.
		return Reached, "the head is of an empty chain", nil
	}
	if a, ok := c.st.(Anchored); ok {
		through, anchorHead, anchored, err := a.ChainAnchor(ctx)
		if err != nil {
			return Unreached, "", err
		}
		cut := func(detail string) (Reach, string, error) {
			res, err := c.Verify(ctx, 0)
			if err != nil {
				return Unreached, "", err
			}
			if !res.OK {
				return Unreached, fmt.Sprintf("row %d would be behind the retention anchor at row %d, and the chain does not verify from it (it breaks at row %d): the anchor is not believed", sh.LastID, through, res.BrokeAtID), nil
			}
			return ReachedCut, detail, nil
		}
		switch {
		case anchored && through == sh.LastID:
			if hmac.Equal(anchorHead, want) {
				return cut(fmt.Sprintf("row %d is the retention anchor, with the HMAC the head names", sh.LastID))
			}
			return Unreached, fmt.Sprintf("row %d is the retention anchor, with another HMAC than the head names", sh.LastID), nil
		case anchored && through > sh.LastID:
			return cut(fmt.Sprintf("row %d was cut by retention, behind the anchor at row %d", sh.LastID, through))
		}
	}
	rows, err := c.st.ListChainAfter(ctx, sh.LastID-1, 1)
	if err != nil {
		return Unreached, "", err
	}
	switch {
	case len(rows) == 0:
		return Unreached, fmt.Sprintf("row %d is gone: the chain ends before it", sh.LastID), nil
	case rows[0].ID != sh.LastID:
		return Unreached, fmt.Sprintf("row %d is gone: the next row is %d", sh.LastID, rows[0].ID), nil
	case !hmac.Equal(rows[0].HMAC, want):
		return Unreached, fmt.Sprintf("row %d is not the row the head names: its HMAC differs", sh.LastID), nil
	}
	return Reached, fmt.Sprintf("row %d carries the HMAC the head names", sh.LastID), nil
}
