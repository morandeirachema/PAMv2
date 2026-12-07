package program

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/config"
	"github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
)

// RunMergePeople is `-merge-people` (PAMv2's Phase 4), of the binary named
// prog (pam-server's since Phase 7, and pam-broker's until it retires), in
// the same environment as the program. Alone it prints who gains what when the agent
// broker's people move into the server's table of people, and the plan's
// digest; with -confirm and that digest it moves them, in one transaction,
// and records it. Until it has run, no replica of the agent broker starts:
// run it while none is running.
func RunMergePeople(prog, same, confirm string, out io.Writer) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "memory" {
		return errors.New("-merge-people needs PAM_DATABASE_URL: the in-memory store keeps no people across a start")
	}
	var names []string
	for _, n := range strings.Split(same, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	plan, err := pgstore.MergePeople(ctx, cfg.DatabaseURL, cfg.DatabaseSchema, pgstore.MergeOptions{Same: names, Confirm: confirm, Reserved: auth.Reserved})
	if plan == nil {
		return err
	}
	printPlan(out, prog, plan, names)
	return err
}

// printPlan writes the plan, what stops it, its digest and what to do next.
func printPlan(out io.Writer, prog string, plan *pgstore.MergePlan, same []string) {
	for _, l := range plan.Lines {
		fmt.Fprintln(out, l)
	}
	if plan.Done {
		return
	}
	if len(plan.Stops) > 0 {
		fmt.Fprintln(out, "What stops the merge:")
		for _, s := range plan.Stops {
			fmt.Fprintln(out, "  "+s)
		}
	}
	fmt.Fprintln(out, "Digest: "+plan.Digest)
	switch {
	case plan.Applied:
		fmt.Fprintln(out, "Merged: the agent broker's people are the server's. Start the agent broker.")
	case len(plan.Stops) > 0:
		fmt.Fprintln(out, "Settle what stops the merge, then run this again.")
	default:
		cmd := prog + " -merge-people"
		if len(same) > 0 {
			cmd += " -same " + strings.Join(same, ",")
		}
		fmt.Fprintf(out, "To merge exactly this, run: %s -confirm %s\n", cmd, plan.Digest)
	}
}
