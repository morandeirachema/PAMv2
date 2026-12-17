package dirgroups

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const example = `
groups:
  - name: tier0-admins
    dn: CN=Tier0 Admins,OU=PAM,DC=example,DC=com
    approvers: approver:2
    min_approvers: 2
    max_minutes: 120
  - name: dmz-operators
    dn: CN=DMZ Operators,OU=PAM,DC=example,DC=com
`

func TestRulesReadAsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups.yaml")
	if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	list := rules.List()
	if len(list) != 2 || list[0].Name != "tier0-admins" || list[1].Name != "dmz-operators" {
		t.Fatalf("rules in the file's order: %+v", list)
	}
	tier0, ok := rules.Get("tier0-admins")
	if !ok || tier0.MinApprovers != 2 || tier0.MaxMinutes != 120 || tier0.DN != "CN=Tier0 Admins,OU=PAM,DC=example,DC=com" {
		t.Fatalf("tier0-admins: %+v", tier0)
	}
	if tiers := tier0.Tiers(); len(tiers) != 1 || tiers[0].Name != "approver" || tiers[0].Count != 2 {
		t.Fatalf("tier0-admins' chain: %+v", tiers)
	}
	dmz, _ := rules.Get("dmz-operators")
	if dmz.MaxMinutes != DefaultMaxMinutes || dmz.Approvers != "" || len(dmz.Tiers()) != 0 {
		t.Fatalf("a rule that names no window and no chain: %+v", dmz)
	}
	if _, ok := rules.Get("domain-admins"); ok {
		t.Fatal("a group the file does not name was found")
	}
	var none *Rules
	if _, ok := none.Get("x"); ok || none.List() != nil {
		t.Fatal("no rules found something")
	}
}

func TestRulesRefuseWhatTheyCannotMean(t *testing.T) {
	cases := map[string]string{
		"no group":                     "groups: []\n",
		"an unknown key":               "groups:\n  - name: a\n    dn: CN=A,DC=x\n    approver: approver\n",
		"a bad name":                   "groups:\n  - name: Tier_0\n    dn: CN=A,DC=x\n",
		"no name":                      "groups:\n  - dn: CN=A,DC=x\n",
		"a name twice":                 "groups:\n  - name: a\n    dn: CN=A,DC=x\n  - name: a\n    dn: CN=B,DC=x\n",
		"no dn":                        "groups:\n  - name: a\n",
		"not a dn":                     "groups:\n  - name: a\n    dn: just words\n",
		"one dn twice":                 "groups:\n  - name: a\n    dn: CN=Admins,DC=x\n  - name: b\n    dn: cn=admins, dc=X\n",
		"a bad chain":                  "groups:\n  - name: a\n    dn: CN=A,DC=x\n    approvers: user=\n",
		"a negative floor":             "groups:\n  - name: a\n    dn: CN=A,DC=x\n    min_approvers: -1\n",
		"a window of more than a week": "groups:\n  - name: a\n    dn: CN=A,DC=x\n    max_minutes: 10081\n",
		"a negative window":            "groups:\n  - name: a\n    dn: CN=A,DC=x\n    max_minutes: -5\n",
		"not yaml":                     "groups: [\n",
	}
	for name, raw := range cases {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}

func TestSameDNComparesAsADirectoryDoes(t *testing.T) {
	same := [][2]string{
		{"CN=Alice,CN=Users,DC=example,DC=com", "cn=alice,cn=users,dc=EXAMPLE,dc=com"},
		{"CN=Alice,CN=Users,DC=example,DC=com", "CN=Alice, CN=Users, DC=example, DC=com"},
		{`CN=Smith\, John,DC=x`, `cn=smith\, john,dc=x`},
	}
	for _, p := range same {
		if !SameDN(p[0], p[1]) {
			t.Errorf("%q and %q are one entry", p[0], p[1])
		}
	}
	if SameDN("CN=Alice,DC=x", "CN=Alicia,DC=x") || SameDN("CN=Alice,DC=x", "CN=Alice,DC=y") {
		t.Error("two entries compared as one")
	}
}

func TestJudgeFindsWhatPAMv2DidNotPutThere(t *testing.T) {
	members := []string{"CN=alice,DC=x", "CN=eve,DC=x", "cn=BOB,dc=x"}
	holds := []Hold{{RequestID: 1, Member: "CN=alice,DC=x"}, {RequestID: 2, Member: "CN=bob,DC=x"}, {RequestID: 3, Member: "CN=carol,DC=x"}}
	outside, gone := Judge(members, holds)
	if !slices.Equal(outside, []string{"CN=eve,DC=x"}) {
		t.Fatalf("outside: %v", outside)
	}
	if len(gone) != 1 || gone[0].RequestID != 3 {
		t.Fatalf("gone: %+v", gone)
	}
	// An account renamed since it was added is held by its new DN too.
	renamed := []Hold{{RequestID: 4, Member: "CN=dave,OU=Old,DC=x", Now: "CN=dave,OU=New,DC=x"}}
	if outside, gone := Judge([]string{"cn=dave,ou=new,dc=x"}, renamed); outside != nil || gone != nil {
		t.Fatalf("a renamed account: outside %v gone %+v", outside, gone)
	}
	if outside, gone := Judge(nil, nil); outside != nil || gone != nil {
		t.Fatal("an empty group with nothing held judged something")
	}
	if !slices.Equal(Checks, []string{"directory_group_member_outside", "directory_group_unread"}) || strings.Join(Checks, "") == "" {
		t.Fatal("the checks changed")
	}
}
