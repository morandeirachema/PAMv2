package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// runOneName is `pam-server -one-name` (PAMv2's Phase 9, finding CX). Without
// keep it lists the rows one name per person would make one, which keep the
// server from starting (migration 0083); with keep, the operator's choice,
// each kept spelling's rows survive its clashes and the other spellings' are
// deleted, in one transaction; a users row deleted so was an account of its
// own, and its sign-ins, factors and access are deleted with it, not handed
// to the kept person. It runs offline, against PAM_DATABASE_URL, as
// -merge-people does: the server does not start while there is a clash, so
// the choice cannot be made through it.
func runOneName(keep []string, out io.Writer) error {
	dbURL := strings.TrimSpace(os.Getenv("PAM_DATABASE_URL"))
	if dbURL == "" || dbURL == "memory" {
		return fmt.Errorf("PAM_DATABASE_URL must point at a PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if len(keep) == 0 {
		clashes, err := pgstore.NameClashes(ctx, dbURL)
		if err != nil {
			return err
		}
		printClashes(out, clashes)
		if len(clashes) > 0 {
			fmt.Fprintln(out, "choose, for each, the spelling whose rows survive: pam-server -one-name -keep <spelling>[,<spelling>…]")
		}
		return nil
	}
	deleted, left, err := pgstore.KeepNames(ctx, dbURL, keep)
	if err != nil {
		return err
	}
	tables := make([]string, 0, len(deleted))
	for t, n := range deleted {
		if n > 0 {
			tables = append(tables, t)
		}
	}
	sort.Strings(tables)
	for _, t := range tables {
		fmt.Fprintf(out, "deleted %d row(s) of %s\n", deleted[t], t)
	}
	printClashes(out, left)
	if len(left) == 0 {
		fmt.Fprintln(out, "pam-server will now rename every person's name into its one spelling when it starts (migration 0083)")
	}
	return nil
}

func printClashes(out io.Writer, clashes []pgstore.NameClash) {
	if len(clashes) == 0 {
		fmt.Fprintln(out, "no clashes: every person's rows become one name without merging any")
		return
	}
	fmt.Fprintf(out, "%d clash(es): rows that one name per person would make one\n", len(clashes))
	for _, c := range clashes {
		scope := ""
		if c.Scope != "" {
			scope = " (" + c.Scope + ")"
		}
		fmt.Fprintf(out, "  %s%s: %s → %q\n", c.Table, scope, strings.Join(quoteAll(c.Names), ", "), c.Canon)
	}
}

func quoteAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = fmt.Sprintf("%q", n)
	}
	return out
}
