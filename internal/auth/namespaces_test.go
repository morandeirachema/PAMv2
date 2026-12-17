package auth

import (
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 31: the namespaces a person's grants name are how far an exec
// session reaches. They add up across the admitting grants; one that names
// none reaches all; an expired grant, a grant to somebody else or to an
// agent, and a grant scoped to another credential narrow nothing; and a
// person admitted by no grant is not narrowed.
func TestNamespaceGranted(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	dana := &Principal{Name: "dana", Role: RoleUser, Roles: []Role{RoleUser}, Groups: []string{"sre"}}
	one, two := int64(1), int64(2)
	cases := []struct {
		name   string
		grants []store.TargetGrant
		cred   *int64
		ns     string
		want   bool
	}{
		{"no grant at all", nil, &one, "kube-system", true},
		{"a grant naming none", []store.TargetGrant{{SubjectType: "user", Subject: "dana"}}, &one, "kube-system", true},
		{"named", []store.TargetGrant{{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}}}, &one, "payments", true},
		{"not named", []store.TargetGrant{{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}}}, &one, "kube-system", false},
		{"two grants add up", []store.TargetGrant{
			{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}},
			{SubjectType: "group", Subject: "sre", Namespaces: []string{"kube-system"}}}, &one, "kube-system", true},
		{"an unscoped role grant reaches all", []store.TargetGrant{
			{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}},
			{SubjectType: "role", Subject: "user"}}, &one, "kube-system", true},
		{"an expired grant narrows nothing", []store.TargetGrant{
			{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}, ExpiresAt: &past}}, &one, "kube-system", true},
		{"somebody else's grant", []store.TargetGrant{{SubjectType: "user", Subject: "erin", Namespaces: []string{"payments"}}}, &one, "kube-system", true},
		{"an agent's grant", []store.TargetGrant{{SubjectType: store.GrantSubjectAgent, Subject: "dana", Namespaces: []string{"payments"}}}, &one, "kube-system", true},
		{"a grant for another credential", []store.TargetGrant{{SubjectType: "user", Subject: "dana", CredentialID: &two, Namespaces: []string{"payments"}}}, &one, "kube-system", true},
		{"a grant for this credential", []store.TargetGrant{{SubjectType: "user", Subject: "dana", CredentialID: &one, Namespaces: []string{"payments"}}}, &one, "kube-system", false},
		{"a deny rule is admission's", []store.TargetGrant{{SubjectType: "user", Subject: "dana", Effect: store.GrantDeny, Namespaces: []string{"payments"}}}, &one, "kube-system", true},
		// The review's finding 1: a safe membership names no namespace, and
		// one that does not permit use admits no session, so it widens nothing.
		{"an approve-only membership", []store.TargetGrant{
			{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}},
			{SubjectType: "user", Subject: "dana", Permissions: []string{store.SafePermApprove}}}, &one, "kube-system", false},
		{"a retrieve-only membership", []store.TargetGrant{
			{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}},
			{SubjectType: "group", Subject: "sre", Permissions: []string{store.SafePermRetrieve}}}, &one, "kube-system", false},
		{"an empty membership", []store.TargetGrant{
			{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}},
			{SubjectType: "role", Subject: "user", Permissions: []string{}}}, &one, "kube-system", false},
		{"a membership that may use", []store.TargetGrant{
			{SubjectType: "user", Subject: "dana", Namespaces: []string{"payments"}},
			{SubjectType: "user", Subject: "dana", Permissions: []string{store.SafePermUse}}}, &one, "kube-system", true},
	}
	for _, c := range cases {
		if got := NamespaceGranted(dana, c.grants, c.cred, c.ns, now); got != c.want {
			t.Errorf("%s: NamespaceGranted = %v, want %v", c.name, got, c.want)
		}
	}
}
