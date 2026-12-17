package auth

import (
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// NamespaceGranted reports whether a session that p's grants admit to a
// kubernetes target may reach a pod in namespace (PAMv2's Phase 31). It reads
// the rows admission reads (canAccess, ActionUse): the live allow grants
// matching p, covering credID when one is named, and permitting use. They add
// up, a grant that names no namespace reaches every namespace, and a
// principal admitted without such a row (an administrator's bypass, a target
// no grant gates) is not narrowed. A row that does not admit p to a session
// widens nothing: a safe membership that may only approve or retrieve, or may
// do nothing, names no namespace and would otherwise read as every one.
// Admission itself is the caller's: this only says how far the admitted
// session reaches. A grant to an agent never matches a person, so an agent's
// namespaces never widen or narrow a person's. The brokered kubectl door asks
// the same question (api.runKubectl).
func NamespaceGranted(p *Principal, grants []store.TargetGrant, credID *int64, namespace string, now time.Time) bool {
	matched := false
	for _, g := range grants {
		if g.IsDeny() || !SubjectMatches(p, g.SubjectType, g.Subject) || !store.GrantLive(g.ExpiresAt, g.TimeFrame, now) ||
			!g.CoversCredential(credID) || !store.GrantPermits(g.Permissions, string(ActionUse)) {
			continue
		}
		matched = true
		if len(g.Namespaces) == 0 || slices.Contains(g.Namespaces, namespace) {
			return true
		}
	}
	return !matched
}
