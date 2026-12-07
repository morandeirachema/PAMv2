package pgstore

import "context"

// Reset empties every table and restarts the sequences. It exists for the
// conformance suite and is never called by the server: an administrator who
// wants a clean database drops it.
func (s *Store) Reset(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `TRUNCATE targets, credentials, agent_keys, target_grants, public.users, public.sessions, audit_events, chain_events, resume_tokens, parked_calls, call_outcomes, call_results, approval_links, oauth_logins, user_subjects, signin_states, public.settings, reviews, delegations, call_args, upstream_pins, public.key_material, modern_runs, stopped_runs, subject_signals, spent_sets, plans, plan_steps, agent_usage, pending_drops, rule_budgets, tainted_runs, dpop_proofs, backchannel_requests RESTART IDENTITY CASCADE`)
	return err
}
