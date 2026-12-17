package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// fakeGroupDir is an ldapConn over a small directory of accounts and groups,
// answering the requests LDAPGroups makes as Active Directory does: an
// account found by the sign-in's filter, a group asked about one member at
// its own entry, its members read whole or, past rangeSize, in ranges
// (member;range=0-1), and members added and taken out by a Modify of the
// member attribute, refused with the result codes a directory uses.
type fakeGroupDir struct {
	binds     map[string]string   // dn -> password
	accounts  map[string][]string // sAMAccountName -> DNs
	disabled  map[string]bool     // DN -> ACCOUNTDISABLE set
	groups    map[string][]string // lower-cased group DN -> member DNs
	rangeSize int
	bound     string
	modifies  []*ldap.ModifyRequest
	searches  []*ldap.SearchRequest
}

func (f *fakeGroupDir) Bind(dn, password string) error {
	if pw, ok := f.binds[dn]; ok && pw == password {
		f.bound = dn
		return nil
	}
	return ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
}

var (
	accountFilterRE = regexp.MustCompile(`^\(sAMAccountName=(.*)\)$`)
	memberFilterRE  = regexp.MustCompile(`^\(member=(.*)\)$`)
)

// unescapeFilter undoes ldap.EscapeFilter's \xx escapes.
func unescapeFilter(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (f *fakeGroupDir) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.searches = append(f.searches, req)
	if f.bound == "" {
		return nil, ldap.NewError(ldap.LDAPResultOperationsError, errors.New("bind first"))
	}
	if req.Scope == ldap.ScopeWholeSubtree {
		m := accountFilterRE.FindStringSubmatch(req.Filter)
		if m == nil {
			return nil, fmt.Errorf("fake: unexpected filter %q", req.Filter)
		}
		res := &ldap.SearchResult{}
		for _, dn := range f.accounts[unescapeFilter(m[1])] {
			if req.SizeLimit > 0 && len(res.Entries) == req.SizeLimit {
				return res, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("size limit exceeded"))
			}
			uac := "512"
			if f.disabled[dn] {
				uac = "514"
			}
			res.Entries = append(res.Entries, &ldap.Entry{DN: dn,
				Attributes: []*ldap.EntryAttribute{{Name: "userAccountControl", Values: []string{uac}}}})
		}
		return res, nil
	}
	members, ok := f.groups[strings.ToLower(req.BaseDN)]
	if !ok || req.Scope != ldap.ScopeBaseObject {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
	}
	if m := memberFilterRE.FindStringSubmatch(req.Filter); m != nil {
		for _, member := range members {
			if strings.EqualFold(member, unescapeFilter(m[1])) {
				return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: req.BaseDN}}}, nil
			}
		}
		return &ldap.SearchResult{}, nil
	}
	entry := &ldap.Entry{DN: req.BaseDN}
	attr := req.Attributes[0]
	lo := 0
	if rest, ok := strings.CutPrefix(attr, "member;range="); ok {
		lo, _ = strconv.Atoi(strings.TrimSuffix(rest, "-*"))
	}
	if f.rangeSize == 0 || len(members) <= f.rangeSize && lo == 0 {
		if len(members) > 0 {
			entry.Attributes = []*ldap.EntryAttribute{{Name: "member", Values: members}}
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}
	hi := lo + f.rangeSize - 1
	name := fmt.Sprintf("member;range=%d-%d", lo, hi)
	if hi >= len(members)-1 {
		hi, name = len(members)-1, fmt.Sprintf("member;range=%d-*", lo)
	}
	entry.Attributes = []*ldap.EntryAttribute{{Name: name, Values: members[lo : hi+1]}}
	return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
}

func (f *fakeGroupDir) Modify(req *ldap.ModifyRequest) error {
	f.modifies = append(f.modifies, req)
	key := strings.ToLower(req.DN)
	members, ok := f.groups[key]
	if !ok {
		return ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
	}
	for _, c := range req.Changes {
		if c.Modification.Type != "member" {
			return fmt.Errorf("fake: unexpected attribute %q", c.Modification.Type)
		}
		for _, v := range c.Modification.Vals {
			i := slices.IndexFunc(members, func(m string) bool { return strings.EqualFold(m, v) })
			switch c.Operation {
			case ldap.AddAttribute:
				if i >= 0 {
					return ldap.NewError(ldap.LDAPResultAttributeOrValueExists, errors.New("already a member"))
				}
				members = append(members, v)
			case ldap.DeleteAttribute:
				if i < 0 {
					return ldap.NewError(ldap.LDAPResultNoSuchAttribute, errors.New("not a member"))
				}
				members = slices.Delete(members, i, i+1)
			default:
				return fmt.Errorf("fake: unexpected operation %d", c.Operation)
			}
		}
	}
	f.groups[key] = members
	return nil
}

func (f *fakeGroupDir) Close() error { return nil }

const (
	tier0DN = "CN=Tier0 Admins,OU=PAM,DC=example,DC=com"
	aliceDN = "CN=Alice,CN=Users,DC=example,DC=com"
)

func newGroupDir() *fakeGroupDir {
	return &fakeGroupDir{
		binds: map[string]string{"CN=svc,DC=example,DC=com": "svc-pw", "CN=pam-groups,DC=example,DC=com": "groups-pw"},
		accounts: map[string][]string{
			"alice": {aliceDN},
			"twin":  {"CN=Twin One,DC=example,DC=com", "CN=Twin Two,DC=example,DC=com"},
			"a*":    {"CN=Star,DC=example,DC=com"},
		},
		groups: map[string][]string{strings.ToLower(tier0DN): {}},
	}
}

func groupWriter(t *testing.T, dir *fakeGroupDir, bindDN, bindPassword string) *LDAPGroups {
	t.Helper()
	a := newLDAPAuth(t, &fakeLDAP{})
	a.dial = func(context.Context) (ldapConn, error) { dir.bound = ""; return dir, nil }
	return a.Groups(bindDN, bindPassword)
}

func TestLDAPGroupsFindTheAccountAsTheSignInDoes(t *testing.T) {
	ctx := context.Background()
	dir := newGroupDir()
	g := groupWriter(t, dir, "", "")
	acct, found, err := g.Account(ctx, " alice ")
	if err != nil || !found || acct.DN != aliceDN || acct.Disabled {
		t.Fatalf("Account(alice): %+v %v %v", acct, found, err)
	}
	if dir.bound != "CN=svc,DC=example,DC=com" {
		t.Fatalf("with no account of its own the writer binds as %q, want the sign-in's", dir.bound)
	}
	last := dir.searches[len(dir.searches)-1]
	if last.BaseDN != "DC=example,DC=com" || last.Filter != "(sAMAccountName=alice)" || last.Scope != ldap.ScopeWholeSubtree {
		t.Fatalf("the account search: base %q filter %q scope %d", last.BaseDN, last.Filter, last.Scope)
	}
	if _, found, err := g.Account(ctx, "twin"); err != nil || found {
		t.Fatalf("two accounts under one name are somebody's: %v %v", found, err)
	}
	if _, found, err := g.Account(ctx, "nobody"); err != nil || found {
		t.Fatalf("no account was found: %v %v", found, err)
	}
	// The name is escaped into the filter: "a*" is one account, not a wildcard.
	if acct, found, _ := g.Account(ctx, "a*"); !found || acct.DN != "CN=Star,DC=example,DC=com" || dir.searches[len(dir.searches)-1].Filter != `(sAMAccountName=a\2a)` {
		t.Fatalf("an escaped name: %+v %v filter %q", acct, found, dir.searches[len(dir.searches)-1].Filter)
	}
	// A disabled account is found, and says so.
	dir.disabled = map[string]bool{aliceDN: true}
	if acct, found, err := g.Account(ctx, "alice"); err != nil || !found || !acct.Disabled {
		t.Fatalf("a disabled account: %+v %v %v", acct, found, err)
	}
	if _, found, _ := g.Account(ctx, "  "); found {
		t.Fatal("a blank name was found")
	}
}

func TestLDAPGroupsAddAndTakeOutTheMember(t *testing.T) {
	ctx := context.Background()
	dir := newGroupDir()
	g := groupWriter(t, dir, "CN=pam-groups,DC=example,DC=com", "groups-pw")
	if in, err := g.IsMember(ctx, tier0DN, aliceDN); err != nil || in {
		t.Fatalf("IsMember before: %v %v", in, err)
	}
	if err := g.AddMember(ctx, tier0DN, aliceDN); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	if dir.bound != "CN=pam-groups,DC=example,DC=com" {
		t.Fatalf("the writer bound as %q, want the account named for groups", dir.bound)
	}
	mod := dir.modifies[len(dir.modifies)-1]
	if mod.DN != tier0DN || len(mod.Changes) != 1 || mod.Changes[0].Operation != ldap.AddAttribute ||
		mod.Changes[0].Modification.Type != "member" || !slices.Equal(mod.Changes[0].Modification.Vals, []string{aliceDN}) {
		t.Fatalf("the addition: %+v", mod)
	}
	if err := g.AddMember(ctx, tier0DN, aliceDN); err != nil {
		t.Fatalf("adding a member already there: %v", err)
	}
	if in, err := g.IsMember(ctx, tier0DN, strings.ToLower(aliceDN)); err != nil || !in {
		t.Fatalf("IsMember after: %v %v", in, err)
	}
	if m, err := g.Members(ctx, tier0DN); err != nil || !slices.Equal(m, []string{aliceDN}) {
		t.Fatalf("Members: %v %v", m, err)
	}
	if err := g.RemoveMember(ctx, tier0DN, aliceDN); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	mod = dir.modifies[len(dir.modifies)-1]
	if mod.Changes[0].Operation != ldap.DeleteAttribute || !slices.Equal(mod.Changes[0].Modification.Vals, []string{aliceDN}) {
		t.Fatalf("the removal: %+v", mod)
	}
	if err := g.RemoveMember(ctx, tier0DN, aliceDN); err != nil {
		t.Fatalf("taking out a member already gone: %v", err)
	}
	if m, err := g.Members(ctx, tier0DN); err != nil || len(m) != 0 {
		t.Fatalf("Members after: %v %v", m, err)
	}
}

func TestLDAPGroupsReadARangedGroupToItsEnd(t *testing.T) {
	ctx := context.Background()
	dir := newGroupDir()
	var all []string
	for i := range 7 {
		all = append(all, fmt.Sprintf("CN=m%d,DC=example,DC=com", i))
	}
	dir.groups[strings.ToLower(tier0DN)] = all
	dir.rangeSize = 3
	m, err := groupWriter(t, dir, "", "").Members(ctx, tier0DN)
	if err != nil || !slices.Equal(m, all) {
		t.Fatalf("a ranged reading: %v %v, want %v", m, err, all)
	}
	var asked []string
	for _, s := range dir.searches {
		asked = append(asked, s.Attributes...)
	}
	if !slices.Equal(asked, []string{"member", "member;range=3-*", "member;range=6-*"}) {
		t.Fatalf("the ranges asked for: %v", asked)
	}
}

func TestLDAPGroupsRefuseWhatIsNotThere(t *testing.T) {
	ctx := context.Background()
	dir := newGroupDir()
	g := groupWriter(t, dir, "", "")
	missing := "CN=No Such Group,DC=example,DC=com"
	if _, err := g.IsMember(ctx, missing, aliceDN); !errors.Is(err, errNoSuchGroup) {
		t.Fatalf("IsMember on no group: %v", err)
	}
	if _, err := g.Members(ctx, missing); !errors.Is(err, errNoSuchGroup) {
		t.Fatalf("Members on no group: %v", err)
	}
	if err := g.AddMember(ctx, missing, aliceDN); !errors.Is(err, errNoSuchGroup) {
		t.Fatalf("AddMember on no group: %v", err)
	}
	if err := g.RemoveMember(ctx, missing, aliceDN); !errors.Is(err, errNoSuchGroup) {
		t.Fatalf("RemoveMember on no group: %v", err)
	}
	// A wrong password for the group writer changes nothing.
	bad := groupWriter(t, dir, "CN=pam-groups,DC=example,DC=com", "wrong")
	before := len(dir.modifies)
	if err := bad.AddMember(ctx, tier0DN, aliceDN); err == nil || len(dir.modifies) != before {
		t.Fatalf("a failed bind added a member: %v", err)
	}
}
