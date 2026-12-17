package auth

import (
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// NamespaceGranted reports whether a session that p's grants admit to a
// kubernetes target may reach a pod in namespace (PAMv2's Phase 31). It reads
// the grants as EffectiveRights reads their rights: the live allow grants
// matching p (and covering credID, when one is named) add up, a grant that
// names no namespace reaches every namespace, and a principal admitted
// without a matching grant (an administrator's bypass, a target no grant
// gates) is not narrowed. Admission itself is the caller's: this only says
// how far the admitted session reaches. A grant to an agent never matches a
// person, so an agent's namespaces never widen or narrow a person's.
func NamespaceGranted(p *Principal, grants []store.TargetGrant, credID *int64, namespace string, now time.Time) bool {
	matched := false
	for _, g := range grants {
		if g.IsDeny() || !SubjectMatches(p, g.SubjectType, g.Subject) || !store.GrantLive(g.ExpiresAt, g.TimeFrame, now) || !g.CoversCredential(credID) {
			continue
		}
		matched = true
		if len(g.Namespaces) == 0 || slices.Contains(g.Namespaces, namespace) {
			return true
		}
	}
	return !matched
}
