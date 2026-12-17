package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/store"
)

// scimKey mints a SCIM key as the bootstrap administrator: for groups too, or
// for the roster alone.
func (f *groupsFixture) scimKey(name string, groups bool) string {
	f.t.Helper()
	code, d := f.do(http.MethodPost, "/v1/scim-keys", testAPIKey, map[string]any{"name": name, "owner": "idp-team", "manage_groups": groups})
	if code != http.StatusCreated || jsonMap(f.t, d)["manage_groups"] != groups {
		f.t.Fatalf("minting SCIM key %s: %d %s", name, code, d)
	}
	return jsonMap(f.t, d)["token"].(string)
}

func (f *groupsFixture) scim(method, path, token string, body any) (int, map[string]any) {
	f.t.Helper()
	code, d := scimDo(f.t, f.srv, method, path, token, body)
	if len(d) == 0 {
		return code, nil
	}
	return code, jsonMap(f.t, d)
}

// scimGroup creates a group as a provider does and returns its SCIM id.
func (f *groupsFixture) scimGroup(token, displayName string, members ...int64) string {
	f.t.Helper()
	ms := []map[string]any{}
	for _, id := range members {
		ms = append(ms, map[string]any{"value": itoa(id)})
	}
	code, g := f.scim(http.MethodPost, "/scim/v2/Groups", token, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": displayName, "members": ms,
	})
	if code != http.StatusCreated {
		f.t.Fatalf("creating group %s: %d %v", displayName, code, g)
	}
	return g["id"].(string)
}

// members is who the key sees in a group, by username.
func (f *groupsFixture) members(token, gid string) []string {
	f.t.Helper()
	code, g := f.scim(http.MethodGet, "/scim/v2/Groups/"+gid, token, nil)
	if code != http.StatusOK {
		f.t.Fatalf("reading group %s: %d %v", gid, code, g)
	}
	var out []string
	for _, m := range g["members"].([]any) {
		out = append(out, m.(map[string]any)["display"].(string))
	}
	slices.Sort(out)
	return out
}

func patchOps(ops ...map[string]any) map[string]any {
	return map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": ops}
}

func (f *groupsFixture) person(name, role string) int64 {
	f.t.Helper()
	code, d := f.do(http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": name, "role": role})
	if code != http.StatusCreated {
		f.t.Fatalf("creating %s: %d %s", name, code, d)
	}
	return int64(jsonMap(f.t, d)["id"].(float64))
}

// TestAProviderPutsAPersonInAGroup is PAMv2's Phase 23, end to end: a
// provider creates a group over /scim/v2/Groups and puts a person in it, in
// the requests Entra ID and Okta send, and the person reaches the group's
// target with the token they already held, with no new sign-in and no grant
// written for them; taken out, they lose it at their next request. Every
// membership is on record as the key's.
func TestAProviderPutsAPersonInAGroup(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	ctx := context.Background()
	tok := f.scimKey("entra", true)

	// Entra ID asks first, without members, and creates when there is none.
	code, list := f.scim(http.MethodGet, `/scim/v2/Groups?excludedAttributes=members&filter=displayName+eq+%22DBAs%22`, tok, nil)
	if code != http.StatusOK || list["totalResults"].(float64) != 0 {
		t.Fatalf("a group that does not exist yet: %d %v", code, list)
	}
	code, made := f.scim(http.MethodPost, "/scim/v2/Groups", tok, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:schemas:core:2.0:Group", "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"},
		"externalId": "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159", "displayName": "DBAs", "members": []any{},
	})
	if code != http.StatusCreated || made["displayName"] != "DBAs" || made["externalId"] != "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159" {
		t.Fatalf("creating the group: %d %v", code, made)
	}
	gid := made["id"].(string)
	if meta := made["meta"].(map[string]any); meta["resourceType"] != "Group" || meta["created"] == "" {
		t.Fatalf("the group's meta: %v", meta)
	}
	wantAudit(t, f.st, "scim.group_create", `group:"dbas"`, "external_id:")
	code, list = f.scim(http.MethodGet, `/scim/v2/Groups?excludedAttributes=members&filter=displayName+eq+%22dbas%22`, tok, nil)
	if code != http.StatusOK || list["totalResults"].(float64) != 1 {
		t.Fatalf("the group, asked for in other capitals: %d %v", code, list)
	}
	if _, has := list["Resources"].([]any)[0].(map[string]any)["members"]; has {
		t.Fatal("members were sent to a request that excluded them")
	}
	if code, dup := f.scim(http.MethodPost, "/scim/v2/Groups", tok, map[string]any{"displayName": "dbas"}); code != http.StatusConflict || dup["scimType"] != "uniqueness" {
		t.Fatalf("a second group of the name: %d %v", code, dup)
	}

	// Entra ID adds a member: op in capitals, the member under "members".
	if code := f.reveal(f.danaTok); code != http.StatusForbidden {
		t.Fatalf("dana before she is in the group: %d, want 403", code)
	}
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "Add", "path": "members", "value": []map[string]any{{"$ref": nil, "value": itoa(f.dana)}}},
	)); code != http.StatusNoContent {
		t.Fatalf("adding a member: %d %v", code, d)
	}
	if code := f.reveal(f.danaTok); code != http.StatusOK {
		t.Fatalf("dana, put in the group by the provider, with the token she held: %d, want 200", code)
	}
	if grants, _ := f.st.ListTargetGrants(ctx, f.target); len(grants) != 1 || grants[0].SubjectType != store.GrantSubjectGroup {
		t.Fatalf("a grant was written for her: %+v", grants)
	}
	if got := f.members(tok, gid); !slices.Equal(got, []string{"dana"}) {
		t.Fatalf("the group's members: %v", got)
	}
	events, _ := f.st.ListAudit(ctx, 50)
	found := false
	for _, e := range events {
		if e.Action == "user.groups_changed" && e.Actor == "scim:entra" && strings.Contains(e.Detail, `user:dana added:"dbas"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the membership is not on record as the key's: %v", auditActions(events))
	}
	// Adding her again changes nothing and is no error.
	if code, _ := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": itoa(f.dana)}}},
	)); code != http.StatusNoContent {
		t.Fatalf("adding a member twice: %d", code)
	}

	// Entra ID removes a member by value under the same path.
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "Remove", "path": "members", "value": []map[string]any{{"$ref": nil, "value": itoa(f.dana)}}},
	)); code != http.StatusNoContent {
		t.Fatalf("removing a member: %d %v", code, d)
	}
	if code := f.reveal(f.danaTok); code != http.StatusForbidden {
		t.Fatalf("dana, taken out by the provider, at her next request: %d, want 403", code)
	}
	// Removing who is not there, or nobody at all, is nothing to do.
	if code, _ := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "remove", "path": `members[value eq "` + itoa(f.dana) + `"]`},
		map[string]any{"op": "remove", "path": `members[value eq "424242"]`},
	)); code != http.StatusNoContent {
		t.Fatalf("removing who is not a member: %d", code)
	}

	// Okta's shapes: a member with its display, removal by a filtered path,
	// and the group's attributes in a value with no path.
	erin := f.person("erin", "revealer")
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": itoa(f.dana), "display": "dana@example.com"}, {"value": itoa(erin), "display": "erin@example.com"}}},
	)); code != http.StatusNoContent {
		t.Fatalf("okta adds two members: %d %v", code, d)
	}
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "remove", "path": `members[value eq "` + itoa(erin) + `"]`},
	)); code != http.StatusNoContent {
		t.Fatalf("okta removes one: %d %v", code, d)
	}
	if got := f.members(tok, gid); !slices.Equal(got, []string{"dana"}) {
		t.Fatalf("after okta's requests the members are %v", got)
	}
	// The name is what grants name. Its capitals may change; the name not.
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "replace", "value": map[string]any{"id": gid, "displayName": "Database Admins"}},
	)); code != http.StatusBadRequest || d["scimType"] != "mutability" {
		t.Fatalf("renaming a group: %d %v", code, d)
	}
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "Replace", "path": "displayName", "value": "dbAs"},
		map[string]any{"op": "replace", "path": "externalId", "value": "okta-00g1"},
	)); code != http.StatusNoContent {
		t.Fatalf("changing how the name is written: %d %v", code, d)
	}
	if _, g := f.scim(http.MethodGet, "/scim/v2/Groups/"+gid, tok, nil); g["displayName"] != "dbAs" || g["externalId"] != "okta-00g1" {
		t.Fatalf("the group after the change: %v", g)
	}
	if code := f.reveal(f.danaTok); code != http.StatusOK {
		t.Fatalf("a change of capitals moved the members: %d", code)
	}
	wantAudit(t, f.st, "scim.group_update", `group:"dbas"`, `display:"dbAs"`)
	if code, list := f.scim(http.MethodGet, `/scim/v2/Groups?filter=externalId+eq+%22okta-00g1%22`, tok, nil); code != http.StatusOK || list["totalResults"].(float64) != 1 {
		t.Fatalf("the group by its external id: %d %v", code, list)
	}

	// A replacement of the whole group: its members become the ones listed.
	code, put := f.scim(http.MethodPut, "/scim/v2/Groups/"+gid, tok, map[string]any{
		"displayName": "dbAs", "externalId": "okta-00g1", "members": []map[string]any{{"value": itoa(erin)}},
	})
	if code != http.StatusOK || len(put["members"].([]any)) != 1 {
		t.Fatalf("replacing the group: %d %v", code, put)
	}
	if got := f.members(tok, gid); !slices.Equal(got, []string{"erin"}) {
		t.Fatalf("after the replacement the members are %v", got)
	}
	if code := f.reveal(f.danaTok); code != http.StatusForbidden {
		t.Fatalf("dana, left out of the replacement: %d, want 403", code)
	}
	// "Remove members", with no value, is every one of them.
	if code, _ := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(map[string]any{"op": "remove", "path": "members"})); code != http.StatusNoContent {
		t.Fatalf("removing every member: %d", code)
	}
	if got := f.members(tok, gid); len(got) != 0 {
		t.Fatalf("after removing every member: %v", got)
	}

	// What cannot be read is refused whole.
	for name, body := range map[string]map[string]any{
		"an operation that is none of the three": patchOps(map[string]any{"op": "move", "path": "members"}),
		"members that are not members":           patchOps(map[string]any{"op": "add", "path": "members", "value": "everyone"}),
		"a member that is a group":               patchOps(map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": gid, "type": "Group"}}}),
		"a member nobody is":                     patchOps(map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": itoa(f.dana)}, {"value": "424242"}}}),
	} {
		if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, body); code != http.StatusBadRequest {
			t.Fatalf("%s: %d %v, want 400", name, code, d)
		}
	}
	if got := f.members(tok, gid); len(got) != 0 {
		t.Fatalf("a refused request changed the members: %v", got)
	}

	// Deleting the group takes it from its members, and it is gone.
	if code, _ := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "add", "value": map[string]any{"members": []map[string]any{{"value": itoa(f.dana)}}}},
	)); code != http.StatusNoContent {
		t.Fatalf("adding a member with no path: %d", code)
	}
	if code, _ := f.scim(http.MethodDelete, "/scim/v2/Groups/"+gid, tok, nil); code != http.StatusNoContent {
		t.Fatalf("deleting the group: %d", code)
	}
	if got := f.rowGroups(f.dana); len(got) != 0 {
		t.Fatalf("a deleted group is still on a member's row: %v", got)
	}
	if code, _ := f.scim(http.MethodGet, "/scim/v2/Groups/"+gid, tok, nil); code != http.StatusNotFound {
		t.Fatalf("a deleted group: %d, want 404", code)
	}
	wantAudit(t, f.st, "scim.group_delete", `group:"dbas"`)
	if code, list := f.scim(http.MethodGet, "/scim/v2/Groups", tok, nil); code != http.StatusOK || list["totalResults"].(float64) != 0 {
		t.Fatalf("the groups after the delete: %d %v", code, list)
	}
}

// TestAScimKeyManagesGroupsOnlyWhenMadeForIt: what a SCIM key may do grew
// with groups, so a key reaches them only when an administrator made it for
// them. A key for the roster is refused at every group route, on record, and
// discovery tells each key what it will be answered. A deployment whose keys
// manage no groups decides every connection as before.
func TestAScimKeyManagesGroupsOnlyWhenMadeForIt(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	roster := f.scimKey("roster", false)
	for _, x := range []struct{ method, path string }{
		{http.MethodGet, "/scim/v2/Groups"}, {http.MethodPost, "/scim/v2/Groups"}, {http.MethodGet, "/scim/v2/Groups/1"},
		{http.MethodPut, "/scim/v2/Groups/1"}, {http.MethodPatch, "/scim/v2/Groups/1"}, {http.MethodDelete, "/scim/v2/Groups/1"},
	} {
		if code, d := f.scim(x.method, x.path, roster, map[string]any{"displayName": "DBAs", "members": []map[string]any{{"value": itoa(f.dana)}}}); code != http.StatusForbidden {
			t.Fatalf("a roster key at %s %s: %d %v, want 403", x.method, x.path, code, d)
		}
	}
	wantAudit(t, f.st, "authz.denied", "reason:scim-key-not-for-groups", "POST", "/scim/v2/Groups")
	if got := f.rowGroups(f.dana); len(got) != 0 {
		t.Fatalf("a roster key gave a group: %v", got)
	}
	if code := f.reveal(f.danaTok); code != http.StatusForbidden {
		t.Fatalf("with no key for groups, dana: %d, want 403 as before", code)
	}
	// The roster is the key's as it was.
	if code, d := f.scim(http.MethodGet, "/scim/v2/Users/"+itoa(f.dana), roster, nil); code != http.StatusOK {
		t.Fatalf("a roster key reading a user: %d %v", code, d)
	}
	types := func(token string) []string {
		t.Helper()
		code, d := f.scim(http.MethodGet, "/scim/v2/ResourceTypes", token, nil)
		if code != http.StatusOK {
			t.Fatalf("resource types: %d %v", code, d)
		}
		var out []string
		for _, r := range d["Resources"].([]any) {
			out = append(out, r.(map[string]any)["name"].(string))
		}
		return out
	}
	if got := types(roster); !slices.Equal(got, []string{"User"}) {
		t.Fatalf("what a roster key is told it provisions: %v", got)
	}
	if got := types(f.scimKey("groups", true)); !slices.Equal(got, []string{"User", "Group"}) {
		t.Fatalf("what a key for groups is told it provisions: %v", got)
	}
	if code, _ := f.scim(http.MethodGet, "/scim/v2/Groups", "not-a-key", nil); code != http.StatusUnauthorized {
		t.Fatalf("no key at all: %d, want 401", code)
	}

	// Only an administrator mints one: whoever holds manage_users without
	// being one gives only the groups they are in, and such a key gives any.
	if code, d := f.do(http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": "helpdesk", "capabilities": []string{"manage_users", "read_inventory"}}); code != http.StatusCreated {
		t.Fatalf("profile: %d %s", code, d)
	}
	_, hd := f.do(http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "hal", "role": "helpdesk"})
	halTok := jsonMap(t, hd)["token"].(string)
	if code, d := f.do(http.MethodPost, "/v1/scim-keys", halTok, map[string]any{"name": "hals", "manage_groups": true}); code != http.StatusForbidden {
		t.Fatalf("a delegate minting a key for groups: %d %s, want 403", code, d)
	}
	wantAudit(t, f.st, "authz.denied", "reason:scim-groups-key-needs-admin", "key:hals")
	if code, d := f.do(http.MethodPost, "/v1/scim-keys", halTok, map[string]any{"name": "hals"}); code != http.StatusCreated || jsonMap(t, d)["manage_groups"] != false {
		t.Fatalf("a delegate minting a roster key: %d %s", code, d)
	}
	wantAudit(t, f.st, "scim.key_create", "groups owner:idp-team groups:true")
}

// TestScimGroupsCannotTouchAPrivilegedPerson: a key for groups still manages
// only unprivileged people. A privileged person is no member it may add, a
// request that names one changes nobody, one who holds the group by an
// administrator's hand is not listed and is not taken out, and stays in it
// when the group is replaced or deleted.
func TestScimGroupsCannotTouchAPrivilegedPerson(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	tok := f.scimKey("entra", true)
	admin := f.person("root-admin", "admin")
	if code, d := f.do(http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": "helpdesk", "capabilities": []string{"manage_users", "read_inventory"}}); code != http.StatusCreated {
		t.Fatalf("profile: %d %s", code, d)
	}
	delegate := f.person("hal", "helpdesk")
	gid := f.scimGroup(tok, "DBAs")
	for name, id := range map[string]int64{"an administrator": admin, "a holder of manage_users": delegate} {
		code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
			map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": itoa(f.dana)}, {"value": itoa(id)}}},
		))
		if code != http.StatusBadRequest || d["scimType"] != "invalidValue" {
			t.Fatalf("adding %s: %d %v, want 400", name, code, d)
		}
		if got := f.rowGroups(id); len(got) != 0 {
			t.Fatalf("%s was given a group: %v", name, got)
		}
	}
	if got := f.rowGroups(f.dana); len(got) != 0 {
		t.Fatalf("a refused request still added the member beside the privileged one: %v", got)
	}
	if code, d := f.scim(http.MethodPost, "/scim/v2/Groups", tok, map[string]any{"displayName": "Ops", "members": []map[string]any{{"value": itoa(admin)}}}); code != http.StatusBadRequest {
		t.Fatalf("creating a group with a privileged member: %d %v, want 400", code, d)
	}
	if code, list := f.scim(http.MethodGet, `/scim/v2/Groups?filter=displayName+eq+%22Ops%22`, tok, nil); code != http.StatusOK || list["totalResults"].(float64) != 0 {
		t.Fatalf("the refused group exists: %d %v", code, list)
	}

	// An administrator puts the administrator and dana in the group.
	if code, d := f.do(http.MethodPut, "/api/users/"+itoa(admin)+"/groups", testAPIKey, map[string]any{"groups": []string{"dbas"}}); code != http.StatusOK {
		t.Fatalf("an administrator's groups: %d %s", code, d)
	}
	f.setGroups("dbas")
	if got := f.members(tok, gid); !slices.Equal(got, []string{"dana"}) {
		t.Fatalf("the key sees %v in the group, want dana alone", got)
	}
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "remove", "path": `members[value eq "` + itoa(admin) + `"]`},
	)); code != http.StatusBadRequest {
		t.Fatalf("taking a privileged person out: %d %v, want 400", code, d)
	}
	if code, d := f.scim(http.MethodPut, "/scim/v2/Groups/"+gid, tok, map[string]any{"displayName": "DBAs", "members": []any{}}); code != http.StatusOK {
		t.Fatalf("replacing the members with none: %d %v", code, d)
	}
	if got := f.rowGroups(f.dana); len(got) != 0 {
		t.Fatalf("dana after the replacement: %v", got)
	}
	if got := f.rowGroups(admin); !slices.Equal(got, []string{"dbas"}) {
		t.Fatalf("the replacement took the group from a privileged person: %v", got)
	}
	if code, _ := f.scim(http.MethodDelete, "/scim/v2/Groups/"+gid, tok, nil); code != http.StatusNoContent {
		t.Fatalf("deleting the group: %d", code)
	}
	if got := f.rowGroups(admin); !slices.Equal(got, []string{"dbas"}) {
		t.Fatalf("the delete took the group from a privileged person: %v", got)
	}
}

// TestAGroupNeverHoldsAnAgent: SCIM refuses an agent as a member, whether it
// is named by a row in the non-human role or by an agent's own name, and a
// group in a group is not a member either.
func TestAGroupNeverHoldsAnAgent(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	ctx := context.Background()
	tok := f.scimKey("entra", true)
	gid := f.scimGroup(tok, "DBAs")
	bot := &store.User{Username: "deploy-bot", Role: "agent", TokenHash: "bot-token"}
	if err := f.st.CreateUser(ctx, bot); err != nil {
		t.Fatal(err)
	}
	for name, member := range map[string]map[string]any{
		"a row in the agent role": {"value": itoa(bot.ID)},
		"an agent's name":         {"value": "deploy-bot"},
		"a spiffe id":             {"value": "spiffe://corp/agents/deploy-bot"},
		"a group":                 {"value": gid, "type": "Group"},
	} {
		code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(map[string]any{"op": "add", "path": "members", "value": []map[string]any{member}}))
		if code != http.StatusBadRequest {
			t.Fatalf("%s as a member: %d %v, want 400", name, code, d)
		}
	}
	if u, _ := f.st.GetUser(ctx, bot.ID); len(u.Groups) != 0 {
		t.Fatalf("an agent's row holds %v", u.Groups)
	}
	if code, d := f.scim(http.MethodPost, "/scim/v2/Groups", tok, map[string]any{"displayName": "Bots", "members": []map[string]any{{"value": itoa(bot.ID)}}}); code != http.StatusBadRequest {
		t.Fatalf("a group created with an agent in it: %d %v, want 400", code, d)
	}
}

// TestAGroupGivesNoRole: roles stay with the role map. A group named as a
// role or as a profile is refused, because a policy rule's approvers admits
// roles and groups in one list; and a person a provider puts in a group keeps
// the role they had.
func TestAGroupGivesNoRole(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	tok := f.scimKey("entra", true)
	for _, name := range []string{"admin", "Approver", "AUDITOR", "user", "agent", "Revealer", "with:colon", ""} {
		if code, d := f.scim(http.MethodPost, "/scim/v2/Groups", tok, map[string]any{"displayName": name}); code != http.StatusBadRequest || d["scimType"] != "invalidValue" {
			t.Fatalf("a group named %q: %d %v, want 400", name, code, d)
		}
	}
	if code, d := f.scim(http.MethodPost, "/scim/v2/Groups", tok, map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("a group with no name: %d %v, want 400", code, d)
	}
	f.scimGroup(tok, "PAM Admins", f.dana)
	u, err := f.st.GetUser(context.Background(), f.dana)
	if err != nil || u.Role != "revealer" {
		t.Fatalf("dana's role after joining a group: %+v %v", u, err)
	}
	code, me := f.do(http.MethodGet, "/api/me", f.danaTok, nil)
	if code != http.StatusOK || jsonMap(t, me)["role"] != "revealer" {
		t.Fatalf("who dana is after joining a group: %d %s", code, me)
	}
	if code, _ := f.do(http.MethodGet, "/api/users", f.danaTok, nil); code != http.StatusForbidden {
		t.Fatalf("a group named for administrators let its member manage users: %d", code)
	}
}

// TestTwoUpdatesAtOnceBothHold is the defect Password Safe 26.3.2 fixed, held
// here by a test: changes to one group sent together are all found
// afterwards, and so are changes that put one person in several groups at
// once.
func TestTwoUpdatesAtOnceBothHold(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	tok := f.scimKey("entra", true)
	gid := f.scimGroup(tok, "DBAs")
	const n = 16
	var people []int64
	for i := 0; i < n; i++ {
		people = append(people, f.person(fmt.Sprintf("p%02d", i), "user"))
	}
	together := func(requests int, send func(i int) int) {
		t.Helper()
		var wg sync.WaitGroup
		start := make(chan struct{})
		codes := make([]int, requests)
		for i := 0; i < requests; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				codes[i] = send(i)
			}(i)
		}
		close(start)
		wg.Wait()
		for i, code := range codes {
			if code != http.StatusNoContent {
				t.Fatalf("request %d of %d sent together: %d", i, requests, code)
			}
		}
	}
	// Sixteen changes to one group, each adding its own member.
	together(n, func(i int) int {
		code, _ := scimDo(t, f.srv, http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
			map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": itoa(people[i])}}}))
		return code
	})
	if got := f.members(tok, gid); len(got) != n {
		t.Fatalf("%d members added together, %d found: %v", n, len(got), got)
	}
	// One person put in sixteen groups at once: sixteen changes to one row.
	var groups []string
	for i := 0; i < n; i++ {
		groups = append(groups, f.scimGroup(tok, fmt.Sprintf("Team %02d", i)))
	}
	together(n, func(i int) int {
		code, _ := scimDo(t, f.srv, http.MethodPatch, "/scim/v2/Groups/"+groups[i], tok, patchOps(
			map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": itoa(f.dana)}}}))
		return code
	})
	if got := f.rowGroups(f.dana); len(got) != n {
		t.Fatalf("one person put in %d groups together holds %d: %v", n, len(got), got)
	}
	// And taken out of half while put back in the others: none is lost.
	together(n, func(i int) int {
		op := map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": itoa(f.dana)}}}
		if i%2 == 0 {
			op = map[string]any{"op": "remove", "path": `members[value eq "` + itoa(f.dana) + `"]`}
		}
		code, _ := scimDo(t, f.srv, http.MethodPatch, "/scim/v2/Groups/"+groups[i], tok, patchOps(op))
		return code
	})
	if got := f.rowGroups(f.dana); len(got) != n/2 {
		t.Fatalf("after %d removals beside %d additions the row holds %d groups: %v", n/2, n/2, len(got), got)
	}
}

// TestLeavingAGroupClosesEveryDoorOfTheAPI is the rule of every door for
// PAMv2's Phase 23, at the API: the doors through which a person reaches a
// target or takes a secret out each read the person's groups at the request.
// A provider puts dana in a group and each opens to the token she already
// held; the provider takes her out and each is closed at her next request.
// The gateways have the same test in internal/proxy
// (TestLeavingAGroupClosesTheGateways).
func TestLeavingAGroupClosesEveryDoorOfTheAPI(t *testing.T) {
	fc := &fakeConnector{} // a check-in rotates the secret
	f := newGroupsFixture(t, api.Options{ScimEnabled: true, CA: sshca.New(mustTestSigner(t)), ExtensionTokenTTL: time.Hour,
		Rotators: map[string]rotate.Rotator{"ssh": fc}, Verifiers: map[string]rotate.Verifier{"ssh": fc}})
	tok := f.scimKey("entra", true)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	doors := []struct {
		name   string
		open   func() int
		ok, no int
	}{
		{"reveal", func() int { return f.reveal(f.danaTok) }, http.StatusOK, http.StatusForbidden},
		{"a signed SSH certificate", func() int {
			_, chd := f.do(http.MethodPost, "/api/ca/ssh/challenge", f.danaTok, map[string]any{})
			ch, _ := jsonMap(t, chd)["challenge"].(string)
			sig, err := signer.Sign(rand.Reader, []byte(ch))
			if err != nil {
				t.Fatal(err)
			}
			code, _ := f.do(http.MethodPost, "/api/ca/ssh/sign", f.danaTok, map[string]any{
				"public_key": pubLine, "challenge": ch, "signature": base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), "target": "db-01", "principal": "root",
			})
			return code
		}, http.StatusOK, http.StatusForbidden},
		{"what the reach report says she reaches", func() int {
			code, body := f.do(http.MethodGet, "/api/access/ranking?limit=500", testAPIKey, nil)
			if code != http.StatusOK {
				t.Fatalf("ranking: %d %s", code, body)
			}
			for _, x := range jsonMap(t, body)["subjects"].([]any) {
				if m := x.(map[string]any); m["kind"] == "person" && m["name"] == "dana" && len(m["reaches"].([]any)) > 0 {
					return http.StatusOK
				}
			}
			return http.StatusForbidden
		}, http.StatusOK, http.StatusForbidden},
		// Last: it leaves a lease open.
		{"checkout", func() int {
			code, _ := f.do(http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", f.cred), f.danaTok, map[string]any{"reason": "maintenance"})
			return code
		}, http.StatusCreated, http.StatusForbidden},
	}
	closed := func(when string) {
		t.Helper()
		for _, d := range doors {
			if code := d.open(); code != d.no {
				t.Fatalf("%s, %s: %d, want %d", when, d.name, code, d.no)
			}
		}
	}
	closed("before dana is in the group")
	gid := f.scimGroup(tok, "DBAs", f.dana)
	for _, d := range doors {
		if code := d.open(); code != d.ok {
			t.Fatalf("put in the group by the provider, %s: %d, want %d", d.name, code, d.ok)
		}
	}
	// A token made from her while she was in the group, the browser
	// extension's, carries what she was then; it is a sign-in of hers, and
	// leaving the group takes the group from it too. So do the tokens the
	// desktop viewers and the console's terminal open their sessions with.
	extension := mintExtension(t, f.srv, f.danaTok)
	if code := f.reveal(extension); code != http.StatusOK {
		t.Fatalf("a token made while in the group: %d, want 200", code)
	}
	doors = append(doors, struct {
		name   string
		open   func() int
		ok, no int
	}{"reveal, with a token made while she was in the group", func() int { return f.reveal(extension) }, http.StatusOK, http.StatusForbidden})
	// She checks the secret back in, so the next refusal is the group's and
	// not the lease's.
	if code, d := f.do(http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkin", f.cred), f.danaTok, nil); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("checking in: %d %s", code, d)
	}
	if code, d := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(
		map[string]any{"op": "remove", "path": `members[value eq "` + itoa(f.dana) + `"]`},
	)); code != http.StatusNoContent {
		t.Fatalf("taking dana out: %d %v", code, d)
	}
	closed("taken out by the provider")
}

// TestAPatchPathNotReadIsRefused (the review of 2026-12-16): a member
// removal this server does not read answered 204, and the person stayed in
// the group while the provider believed them out. Each such path is a 400
// invalidPath, and the group is as it was.
func TestAPatchPathNotReadIsRefused(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	tok := f.scimKey("idp", true)
	gid := f.scimGroup(tok, "dbas", f.dana)
	for _, path := range []string{"members[value eq " + itoa(f.dana) + "]", `members[value eq "` + itoa(f.dana) + `" or value eq "999"]`, `members[display eq "dana"]`, "displayName", "nickName"} {
		code, body := f.scim(http.MethodPatch, "/scim/v2/Groups/"+gid, tok, patchOps(map[string]any{"op": "remove", "path": path}))
		if code != http.StatusBadRequest || body["scimType"] != "invalidPath" {
			t.Fatalf("remove %s: %d %v", path, code, body)
		}
	}
	if got := f.members(tok, gid); len(got) != 1 || got[0] != "dana" {
		t.Fatalf("the group after the refused removals: %v", got)
	}
}

// TestAKeyForGroupsLeavesWhoSignsInPrivileged (FM, the review of 2026-12-16):
// a person whose row says user, and whom the directory signs in as an
// administrator, is not a groups key's: it cannot add them, and does not show
// them. /scim/v2/Users still sees them, so the provider can still
// deprovision a person its directory makes an administrator.
func TestAKeyForGroupsLeavesWhoSignsInPrivileged(t *testing.T) {
	f := newGroupsFixture(t, api.Options{ScimEnabled: true})
	tok := f.scimKey("idp", true)
	gid := f.scimGroup(tok, "dbas", f.dana)
	if err := f.st.CreateSession(context.Background(), &store.Session{Username: "dana", Role: "user", Roles: "user,admin", TokenHash: "dana-directory-signin", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := f.members(tok, gid); len(got) != 0 {
		t.Fatalf("a person signed in as an administrator is shown: %v", got)
	}
	code, body := f.scim(http.MethodPost, "/scim/v2/Groups", tok, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "ops", "members": []map[string]any{{"value": itoa(f.dana)}},
	})
	if code != http.StatusBadRequest || body["scimType"] != "invalidValue" {
		t.Fatalf("adding a person signed in as an administrator: %d %v", code, body)
	}
	if code, _ := f.scim(http.MethodGet, "/scim/v2/Users/"+itoa(f.dana), tok, nil); code != http.StatusOK {
		t.Fatalf("/scim/v2/Users no longer sees them: %d", code)
	}
}
