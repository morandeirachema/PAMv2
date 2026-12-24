package api

import (
	"context"
	"fmt"

	"github.com/morandeirachema/pamv2/internal/store"
)

// errNotRecorded is what recordUse returns when its row could not be written.
// It wraps errAuditUnavailable, so a caller that only asks "was this the audit
// trail?" is right either way, and one that must tell "nothing was done" from
// "it ran and the result is withheld" can ask for this one first.
var errNotRecorded = fmt.Errorf("%w; nothing was done", errAuditUnavailable)

// recordUse writes to the audit trail, durably, that actor is about to use a
// vaulted credential against a host, and for what, and reports whether it
// could. Every path in this package that opens a credential in order to act on
// a target itself calls it first: a brokered command, a Kubernetes operation, a
// desktop, a rotation and the checks before it, a reconcile, a secret set by
// hand, an account scan, a forensics pull. When the row cannot be written the caller stops, the
// secret is never opened and the target is never reached.
//
// It is one function and one action name, credential.use, so that "every use
// of this credential" is one query, and so that TestVaultOpensAreRecordedFirst
// can hold every vault.Decrypt in the package to it. The two other ways a
// secret is accounted for before it matters are a delivery to a caller
// (mustAudit before the secret leaves) and a tool call of the built-in broker
// (its intent is written to the broker's chain before Execute runs).
//
// where is the target's name, written as every other row writes it, or the
// host for a credential used somewhere other than its own target (a management
// credential reconfiguring a service on a dependent host; the caller quotes
// that one, which an operator typed). op says what for: winrm, kubectl, rdp, vnc, rotate,
// group-rotate, dependency, reconcile, set-secret, discovery, forensics.
func (s *Server) recordUse(ctx context.Context, actor string, cred *store.Credential, where, op string) error {
	if err := s.auditAs(ctx, actor, "credential.use",
		fmt.Sprintf("credential:%d target:%s cred_user:%s op:%s", cred.ID, where, cred.Username, op)); err != nil {
		return errNotRecorded
	}
	return nil
}
