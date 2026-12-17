package auth

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/morandeirachema/pamv2/internal/dirgroups"
)

// LDAPGroups changes the members of directory groups over the directory the
// people sign in with (PAMv2's Phase 33): the dirgroups.Directory of an
// LDAP or Active Directory deployment. It finds a person's own account as
// the sign-in does (PAM_LDAP_BASE_DN, PAM_LDAP_USER_FILTER) and binds as the
// account the operator named for writing groups, which may be the sign-in's
// own service account or one allowed to change those groups and nothing
// else.
type LDAPGroups struct {
	a            *LDAPAuthenticator
	bindDN       string
	bindPassword string
}

// Groups returns the group writer over a's directory, binding as bindDN with
// bindPassword; an empty bindDN binds as a's own service account.
func (a *LDAPAuthenticator) Groups(bindDN, bindPassword string) *LDAPGroups {
	if bindDN == "" {
		bindDN, bindPassword = a.cfg.BindDN, a.cfg.BindPassword
	}
	return &LDAPGroups{a: a, bindDN: bindDN, bindPassword: bindPassword}
}

// ldapGroupOpTimeout bounds one operation, its connection included. The
// connection closes with the operation's context, which this also releases.
const ldapGroupOpTimeout = 30 * time.Second

// with opens a bound connection for one operation and runs fn on it.
func (g *LDAPGroups) with(ctx context.Context, fn func(c ldapConn) error) error {
	ctx, cancel := context.WithTimeout(ctx, ldapGroupOpTimeout)
	defer cancel()
	c, err := g.a.dial(ctx)
	if err != nil {
		return fmt.Errorf("ldap: dial: %w", err)
	}
	defer c.Close()
	if err := c.Bind(g.bindDN, g.bindPassword); err != nil {
		return fmt.Errorf("ldap: bind for groups failed: %w", err)
	}
	return fn(c)
}

// Account finds username's own account, as the sign-in finds it: its DN now
// and whether it is disabled (Active Directory's ACCOUNTDISABLE bit; a
// directory with no userAccountControl has none), or found false for no such
// account or more than one.
func (g *LDAPGroups) Account(ctx context.Context, username string) (dirgroups.Account, bool, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return dirgroups.Account{}, false, nil
	}
	var acct dirgroups.Account
	var found bool
	err := g.with(ctx, func(c ldapConn) error {
		res, err := c.Search(ldap.NewSearchRequest(
			g.a.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
			fmt.Sprintf(g.a.cfg.UserFilter, ldap.EscapeFilter(username)),
			[]string{"userAccountControl"}, nil,
		))
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return nil // more than one: nobody's own
		}
		if err != nil {
			return fmt.Errorf("ldap: search: %w", err)
		}
		if len(res.Entries) == 1 {
			e := res.Entries[0]
			acct.DN, found = e.DN, true
			if n, err := strconv.Atoi(e.GetAttributeValue("userAccountControl")); err == nil {
				acct.Disabled = n&adAccountDisable != 0
			}
		}
		return nil
	})
	return acct, found, err
}

// errNoSuchGroup is a group DN the directory does not hold.
var errNoSuchGroup = errors.New("ldap: the directory has no such group")

// IsMember reports whether memberDN is a direct member of groupDN, asked of
// the group itself (a base search filtered on the member), so that a group
// too large to list in one reading still answers.
func (g *LDAPGroups) IsMember(ctx context.Context, groupDN, memberDN string) (bool, error) {
	var member bool
	err := g.with(ctx, func(c ldapConn) error {
		res, err := c.Search(ldap.NewSearchRequest(
			groupDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			"(member="+ldap.EscapeFilter(memberDN)+")", []string{"1.1"}, nil,
		))
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return errNoSuchGroup
		}
		if err != nil {
			return fmt.Errorf("ldap: search: %w", err)
		}
		member = len(res.Entries) == 1
		return nil
	})
	return member, err
}

// maxMemberRanges bounds a ranged reading of a group's members (Active
// Directory hands out 1500 values a time): a million and a half members.
const maxMemberRanges = 1000

// Members lists groupDN's direct members. A group Active Directory answers in
// ranges (member;range=0-1499) is read range by range to its end.
func (g *LDAPGroups) Members(ctx context.Context, groupDN string) ([]string, error) {
	var out []string
	err := g.with(ctx, func(c ldapConn) error {
		attr := "member"
		for range maxMemberRanges {
			res, err := c.Search(ldap.NewSearchRequest(
				groupDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
				"(objectClass=*)", []string{attr}, nil,
			))
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return errNoSuchGroup
			}
			if err != nil {
				return fmt.Errorf("ldap: search: %w", err)
			}
			if len(res.Entries) != 1 {
				return errNoSuchGroup
			}
			next := ""
			for _, a := range res.Entries[0].Attributes {
				name := strings.ToLower(a.Name)
				switch {
				case name == "member":
					out = append(out, a.Values...)
				case strings.HasPrefix(name, "member;range="):
					out = append(out, a.Values...)
					_, hi, ok := strings.Cut(strings.TrimPrefix(name, "member;range="), "-")
					if !ok {
						return fmt.Errorf("ldap: a ranged reading of %q says %q", groupDN, a.Name)
					}
					if hi != "*" {
						n, err := strconv.Atoi(hi)
						if err != nil {
							return fmt.Errorf("ldap: a ranged reading of %q says %q", groupDN, a.Name)
						}
						next = fmt.Sprintf("member;range=%d-*", n+1)
					}
				}
			}
			if next == "" {
				return nil
			}
			attr = next
		}
		return fmt.Errorf("ldap: %q has more members than PAMv2 reads", groupDN)
	})
	return out, err
}

// AddMember puts memberDN in groupDN; one already there is not an error.
func (g *LDAPGroups) AddMember(ctx context.Context, groupDN, memberDN string) error {
	return g.with(ctx, func(c ldapConn) error {
		mod := ldap.NewModifyRequest(groupDN, nil)
		mod.Add("member", []string{memberDN})
		err := c.Modify(mod)
		if ldap.IsErrorAnyOf(err, ldap.LDAPResultAttributeOrValueExists, ldap.LDAPResultEntryAlreadyExists) {
			return nil
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return errNoSuchGroup
		}
		if err != nil {
			return fmt.Errorf("ldap: add member: %w", err)
		}
		return nil
	})
}

// RemoveMember takes memberDN out of groupDN; one already gone is not an
// error.
func (g *LDAPGroups) RemoveMember(ctx context.Context, groupDN, memberDN string) error {
	return g.with(ctx, func(c ldapConn) error {
		mod := ldap.NewModifyRequest(groupDN, nil)
		mod.Delete("member", []string{memberDN})
		err := c.Modify(mod)
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) {
			return nil
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return errNoSuchGroup
		}
		if err != nil {
			return fmt.Errorf("ldap: remove member: %w", err)
		}
		return nil
	})
}
