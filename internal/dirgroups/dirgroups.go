// Package dirgroups is PAMv2's Phase 33: just-in-time directory groups. A
// grant can be just in time; a directory group cannot, and membership of a
// domain's administrators is standing until somebody takes it away. Here an
// access request asks for membership of a group for a window: once approved,
// PAMv2 puts the requester's own directory account in the group, and takes it
// out at the window's end, on revocation, and when the person's access is cut.
//
// This package holds what that needs and does not touch a store or a socket:
// the rules (which groups may be asked for, approved by whom, for how long),
// the Directory a deployment changes, and the reading of a group against what
// PAMv2 holds there (Judge). The LDAP directory is auth.LDAPGroups; the
// decisions and the record are the api package's.
package dirgroups

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"gopkg.in/yaml.v3"

	"github.com/morandeirachema/pamv2/internal/store"
)

// Directory is a directory whose groups PAMv2 changes. Every method opens its
// own connection: a pass makes few changes, and a connection held between
// them would be one more thing to keep alive.
type Directory interface {
	// Account finds a person's own account by their name in PAMv2, as the
	// directory's sign-in finds it: its DN now and whether it is disabled, or
	// found false when there is no such account or more than one.
	Account(ctx context.Context, username string) (acct Account, found bool, err error)
	// IsMember reports whether memberDN is a direct member of groupDN.
	IsMember(ctx context.Context, groupDN, memberDN string) (bool, error)
	// Members lists groupDN's direct members, by DN.
	Members(ctx context.Context, groupDN string) ([]string, error)
	// AddMember puts memberDN in groupDN; a member already there is not an
	// error.
	AddMember(ctx context.Context, groupDN, memberDN string) error
	// RemoveMember takes memberDN out of groupDN; a member already gone is
	// not an error.
	RemoveMember(ctx context.Context, groupDN, memberDN string) error
}

// Account is a person's own account as the directory holds it now. Its DN is
// the one the directory gives today: a directory rewrites it when the account
// is renamed or moved, and the members of every group it is in with it.
type Account struct {
	DN       string
	Disabled bool
}

// DefaultMaxMinutes is the longest window of a rule that names none.
const DefaultMaxMinutes = 60

// MaxWindowMinutes bounds any rule's window: a week. A membership asked for
// longer than that is standing access with a date on it.
const MaxWindowMinutes = 7 * 24 * 60

// Rule is one directory group a person may ask to be put in for a window.
type Rule struct {
	// Name is what a request names: lower case, digits and dashes.
	Name string `yaml:"name" json:"name"`
	// DN is the group's distinguished name in the directory.
	DN string `yaml:"dn" json:"dn"`
	// Approvers is the approval chain a request for the group waits on, in
	// the syntax of a target's (approver:2;user=carol;manager). Empty, the
	// request is decided as any access request: by an approver.
	Approvers string `yaml:"approvers,omitempty" json:"approvers,omitempty"`
	// MinApprovers raises how many distinct approvers must approve, as a
	// safe's dual-control floor does for its targets.
	MinApprovers int `yaml:"min_approvers,omitempty" json:"min_approvers,omitempty"`
	// MaxMinutes is the longest window a request may ask for.
	MaxMinutes int `yaml:"max_minutes,omitempty" json:"max_minutes"`
}

// Tiers is the rule's approval chain, parsed.
func (r Rule) Tiers() []store.ApprovalTier {
	tiers, _ := store.ParseApprovalTiers(r.Approvers) // validated when the rules were read
	return tiers
}

// Rules are the groups of one deployment, in the order the file names them.
type Rules struct {
	list []Rule
}

// file is the rules file's shape.
type file struct {
	Groups []Rule `yaml:"groups"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Load reads the rules file at path (PAM_DIRECTORY_GROUPS_FILE).
func Load(path string) (*Rules, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's PAM_DIRECTORY_GROUPS_FILE
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse reads rules: a YAML document with a list under groups. Every rule
// names its group and its DN; a name or a DN appears once; the chain parses;
// an unknown key is an error, so that a misspelt one is not quietly ignored.
func Parse(raw []byte) (*Rules, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var f file
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("directory groups: %w", err)
	}
	if len(f.Groups) == 0 {
		return nil, errors.New("directory groups: the file names no group")
	}
	names, dns := map[string]bool{}, []*ldap.DN{}
	out := &Rules{}
	for i, r := range f.Groups {
		r.Name, r.DN, r.Approvers = strings.TrimSpace(r.Name), strings.TrimSpace(r.DN), strings.TrimSpace(r.Approvers)
		where := fmt.Sprintf("directory groups: group %d", i+1)
		if r.Name != "" {
			where = fmt.Sprintf("directory groups: %q", r.Name)
		}
		if !nameRE.MatchString(r.Name) {
			return nil, fmt.Errorf("%s: name must be lower case letters, digits and dashes, at most 63", where)
		}
		if names[r.Name] {
			return nil, fmt.Errorf("%s: named twice", where)
		}
		names[r.Name] = true
		dn, err := ldap.ParseDN(r.DN)
		if err != nil || r.DN == "" || len(dn.RDNs) == 0 {
			return nil, fmt.Errorf("%s: dn is not a distinguished name", where)
		}
		for _, other := range dns {
			if dn.EqualFold(other) {
				return nil, fmt.Errorf("%s: its dn is another group's", where)
			}
		}
		dns = append(dns, dn)
		if _, err := store.ParseApprovalTiers(r.Approvers); err != nil {
			return nil, fmt.Errorf("%s: approvers: %w", where, err)
		}
		if r.MinApprovers < 0 || r.MinApprovers > 10 {
			return nil, fmt.Errorf("%s: min_approvers must be between 0 and 10", where)
		}
		if r.MaxMinutes == 0 {
			r.MaxMinutes = DefaultMaxMinutes
		}
		if r.MaxMinutes < 1 || r.MaxMinutes > MaxWindowMinutes {
			return nil, fmt.Errorf("%s: max_minutes must be between 1 and %d", where, MaxWindowMinutes)
		}
		out.list = append(out.list, r)
	}
	return out, nil
}

// Get returns the rule named name.
func (rs *Rules) Get(name string) (Rule, bool) {
	if rs == nil {
		return Rule{}, false
	}
	for _, r := range rs.list {
		if r.Name == name {
			return r, true
		}
	}
	return Rule{}, false
}

// List returns every rule, in the file's order.
func (rs *Rules) List() []Rule {
	if rs == nil {
		return nil
	}
	return append([]Rule(nil), rs.list...)
}

// SameDN reports whether a and b name one entry: compared as distinguished
// names, ignoring case and the spelling of spaces and escapes, as a directory
// compares them; two strings that do not parse are compared ignoring case.
func SameDN(a, b string) bool {
	da, errA := ldap.ParseDN(a)
	db, errB := ldap.ParseDN(b)
	if errA != nil || errB != nil {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return da.EqualFold(db)
}

// Hold is a membership PAMv2 holds: the request that put the account in the
// group, by the DN it was added as (Member) and, when the account has been
// renamed or moved since, the DN it has now (Now).
type Hold struct {
	RequestID int64
	Member    string
	Now       string
}

// names reports whether member is the hold's account, by either DN.
func (h Hold) names(member string) bool {
	return SameDN(member, h.Member) || (h.Now != "" && SameDN(member, h.Now))
}

// Judge reads a group's members against what PAMv2 holds there: the members
// no hold accounts for (outside), and the holds whose account the directory
// does not list by either DN (gone). Each is in the order it was given.
func Judge(members []string, holds []Hold) (outside []string, gone []Hold) {
	held := make([]bool, len(holds))
	for _, m := range members {
		found := false
		for i, h := range holds {
			if h.names(m) {
				held[i], found = true, true
			}
		}
		if !found {
			outside = append(outside, m)
		}
	}
	for i, h := range holds {
		if !held[i] {
			gone = append(gone, h)
		}
	}
	return outside, gone
}

// Checks are the hygiene report's checks of the groups PAMv2 manages, in the
// order it reports them.
var Checks = []string{
	"directory_group_member_outside",
	"directory_group_unread",
}
