package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 23: /scim/v2/Groups. A provider creates, reads, changes and
// deletes groups and their members (RFC 7643 and 7644, in the shapes Entra ID
// and Okta document), and a membership it pushes is a group on the person's
// row, in the one spelling of Phase 16, which every door already reads.
//
// What this adds to a SCIM key is real: who is in a group is who reaches what
// a grant to that group gives, and who a policy rule's `approvers:` admits.
// So three things hold here, each by a test:
//
//   - A key reaches these routes only when it was made for them
//     (ScimKey.ManageGroups), by an administrator. Every key from before is
//     refused, and manages the roster as it did.
//   - It still cannot touch a privileged person (scimManages): one is no
//     member it may add or take, and is not listed. Their groups are an
//     administrator's to change (PUT /api/users/{id}/groups).
//   - A group gives no role: one named as a role or a profile is refused, and
//     no route here reads the role map or changes a row's role.
//
// A group never holds an agent: a member is a users row of a person.

const (
	scimGroupSchema   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrorSchema   = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimMaxMembersOut = 10000
)

// scimGroupsAuth is scimAuth for the group routes: the key must have been
// made for groups. Any other key is answered 403 and the attempt is on
// record, as a refused capability is for a person.
func (s *Server) scimGroupsAuth(next scimHandler) http.HandlerFunc {
	return s.scimAuth(func(w http.ResponseWriter, r *http.Request, key *store.ScimKey) {
		if !key.ManageGroups {
			_ = s.auditAs(r.Context(), "scim:"+key.Name, "authz.denied", "reason:scim-key-not-for-groups "+r.Method+" "+auditField(r.URL.Path, 200))
			scimWriteError(w, http.StatusForbidden, "this SCIM key manages the roster, not groups; an administrator mints one for groups")
			return
		}
		next(w, r, key)
	})
}

// scimManages reports whether a SCIM key may act on this user, without
// answering anything: scimInScope's test, for the routes that decide over
// several people at once.
func (s *Server) scimManages(ctx context.Context, u *store.User) bool {
	prin, err := s.resolver.PrincipalForRole(ctx, u.Username, u.Role)
	return err == nil && !prin.IsAdmin() && !prin.Can(auth.CapManageUsers) && !prin.Can(auth.CapUnlimitedVaultAccess)
}

// errRoleChanged is a member whose role changed between the request's check
// and the change: the request is refused, and asked again it is judged anew.
var errRoleChanged = errors.New("a member's role changed while the request was made: send it again")

// scimGroupsManages is scimManages for the groups a key may change (FM, the
// review of 2026-12-16): a person is privileged by their row's role, and
// also by the role a live sign-in of theirs carries, which a directory gives
// at sign-in and the row does not record. Only here: /scim/v2/Users keeps
// the row's role, so that a provider can still deprovision a person its
// directory makes an administrator.
func (s *Server) scimGroupsManages(ctx context.Context, u *store.User) bool {
	if !s.scimManages(ctx, u) {
		return false
	}
	logins, err := s.store.ListSessions(ctx)
	if err != nil {
		return false // cannot tell: not the key's
	}
	name := auth.CanonicalName(u.Username)
	for _, l := range logins {
		if auth.CanonicalName(l.Username) != name {
			continue
		}
		for _, role := range append([]string{l.Role}, strings.Split(l.Roles, ",")...) {
			role = strings.TrimSpace(role)
			if role == "" {
				continue
			}
			caps, err := s.capsForGrant(ctx, role)
			if err != nil || caps[auth.CapManageUsers] || caps[auth.CapUnlimitedVaultAccess] {
				return false
			}
		}
	}
	return true
}

// scimTypedError is scimWriteError with RFC 7644's scimType, which a provider
// reads to tell a value it should correct from a failure it should retry.
func scimTypedError(w http.ResponseWriter, status int, scimType, detail string) {
	writeJSON(w, status, map[string]any{
		"schemas": []string{scimErrorSchema}, "detail": detail, "status": strconv.Itoa(status), "scimType": scimType,
	})
}

type scimMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
}

// scimGroupOut is the wire form of a provider's group. Members is nil when
// the request excluded them, and then the attribute is absent.
type scimGroupOut struct {
	Schemas     []string      `json:"schemas"`
	ID          string        `json:"id"`
	ExternalID  string        `json:"externalId,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     *[]scimMember `json:"members,omitempty"`
	Meta        scimMeta      `json:"meta"`
}

// scimMembers are the people a key sees in a group: the rows that hold its
// name and that the key manages. A privileged person who holds it is an
// administrator's doing and is not shown, as GET /scim/v2/Users/{id} does
// not show them.
func (s *Server) scimMembers(ctx context.Context, g *store.ScimGroup) ([]store.User, error) {
	rows, err := s.store.ListUsersInGroup(ctx, g.Name)
	if err != nil {
		return nil, err
	}
	out := rows[:0]
	for i := range rows {
		if s.scimGroupsManages(ctx, &rows[i]) {
			out = append(out, rows[i])
		}
	}
	return out, nil
}

func (s *Server) scimGroupResource(ctx context.Context, g *store.ScimGroup, withMembers bool) (scimGroupOut, error) {
	const ts = "2006-01-02T15:04:05Z"
	out := scimGroupOut{
		Schemas: []string{scimGroupSchema}, ID: strconv.FormatInt(g.ID, 10), ExternalID: g.ExternalID, DisplayName: g.DisplayName,
		Meta: scimMeta{ResourceType: "Group", Created: g.CreatedAt.UTC().Format(ts), LastModified: g.UpdatedAt.UTC().Format(ts)},
	}
	if !withMembers {
		return out, nil
	}
	rows, err := s.scimMembers(ctx, g)
	if err != nil {
		return out, err
	}
	if len(rows) > scimMaxMembersOut {
		rows = rows[:scimMaxMembersOut]
	}
	members := make([]scimMember, 0, len(rows))
	for _, u := range rows {
		members = append(members, scimMember{Value: strconv.FormatInt(u.ID, 10), Display: u.Username, Type: "User"})
	}
	out.Members = &members
	return out, nil
}

// scimWantsMembers reads RFC 7644 §3.9's excludedAttributes: Entra ID asks for
// a group without its members before every change, and a list that carried
// them would be the whole roster once per group.
func scimWantsMembers(r *http.Request) bool {
	for _, a := range strings.Split(r.URL.Query().Get("excludedAttributes"), ",") {
		if strings.EqualFold(strings.TrimSpace(a), "members") {
			return false
		}
	}
	return true
}

func (s *Server) scimGroupParam(w http.ResponseWriter, r *http.Request) (*store.ScimGroup, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		scimWriteError(w, http.StatusNotFound, "no such group")
		return nil, false
	}
	g, err := s.store.GetScimGroup(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			scimWriteError(w, http.StatusNotFound, "no such group")
		} else {
			scimWriteError(w, http.StatusInternalServerError, "internal error")
		}
		return nil, false
	}
	return g, true
}

// scimResourceTypes implements GET /scim/v2/ResourceTypes: what this key can
// provision. Group is listed for a key made for groups and for no other, so a
// provider's discovery agrees with what its requests will be answered.
func (s *Server) scimResourceTypes(w http.ResponseWriter, r *http.Request, key *store.ScimKey) {
	types := []map[string]any{{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
		"id":      "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema,
		"schemaExtensions": []map[string]any{{"schema": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User", "required": false}},
	}}
	if key.ManageGroups {
		types = append(types, map[string]any{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":      "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": len(types), "startIndex": 1, "itemsPerPage": len(types), "Resources": types,
	})
}

// listScimGroups implements GET /scim/v2/Groups: one group by
// `displayName eq "…"` or `externalId eq "…"` (an empty list when there is
// none, the answer a provider reads before it creates), or a page of all.
func (s *Server) listScimGroups(w http.ResponseWriter, r *http.Request, _ *store.ScimKey) {
	all, err := s.store.ListScimGroups(r.Context())
	if err != nil {
		scimWriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	startIndex, count := 1, scimMaxResults
	if f := r.URL.Query().Get("filter"); f != "" {
		attr, value, ok := parseScimFilter(f)
		if !ok {
			scimWriteError(w, http.StatusBadRequest, `unsupported filter — only <attr> eq "value" is supported`)
			return
		}
		var keep func(store.ScimGroup) bool
		switch attr {
		case "displayname":
			// A group has one spelling: "DBAs" and "dbas" are the same group.
			keep = func(g store.ScimGroup) bool { return g.Name == auth.CanonicalGroup(value) }
		case "externalid":
			keep = func(g store.ScimGroup) bool { return value != "" && g.ExternalID == value }
		default:
			scimWriteError(w, http.StatusBadRequest, `unsupported filter attribute — only displayName and externalId are supported`)
			return
		}
		all = slices.DeleteFunc(all, func(g store.ScimGroup) bool { return !keep(g) })
	} else {
		if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 0 {
			startIndex = v
		}
		if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && v > 0 && v < count {
			count = v
		}
	}
	withMembers := scimWantsMembers(r)
	resources := []scimGroupOut{}
	if lo := startIndex - 1; lo < len(all) {
		for i := lo; i < len(all) && i < lo+count; i++ {
			res, err := s.scimGroupResource(r.Context(), &all[i], withMembers)
			if err != nil {
				scimWriteError(w, http.StatusInternalServerError, "internal error")
				return
			}
			resources = append(resources, res)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schemas": []string{scimListSchema}, "totalResults": len(all), "startIndex": startIndex, "itemsPerPage": len(resources), "Resources": resources,
	})
}

// getScimGroup implements GET /scim/v2/Groups/{id}.
func (s *Server) getScimGroup(w http.ResponseWriter, r *http.Request, _ *store.ScimKey) {
	g, ok := s.scimGroupParam(w, r)
	if !ok {
		return
	}
	res, err := s.scimGroupResource(r.Context(), g, scimWantsMembers(r))
	if err != nil {
		scimWriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type scimMemberIn struct {
	Value string `json:"value"`
	Type  string `json:"type"`
}

type scimGroupIn struct {
	DisplayName *string         `json:"displayName"`
	ExternalID  *string         `json:"externalId"`
	Members     *[]scimMemberIn `json:"members"`
}

// errScimMember is a member a request names that this key may not put in a
// group or take out of one: nobody, a privileged person, an agent, or a
// group. All four read the same to the provider, as an out-of-scope user
// reads as absent on /Users.
type errScimMember struct{ value string }

func (e errScimMember) Error() string {
	return fmt.Sprintf("members: %q is not a user this key manages", e.value)
}

// scimMemberUser resolves one member reference to the person it names. A
// group in a group is not modelled, and is said so.
func (s *Server) scimMemberUser(ctx context.Context, m scimMemberIn) (*store.User, error) {
	if m.Type != "" && !strings.EqualFold(m.Type, "User") {
		return nil, fmt.Errorf("members: only users are members here; a %s is not", auditField(m.Type, 32))
	}
	id, err := strconv.ParseInt(strings.TrimSpace(m.Value), 10, 64)
	if err != nil || id < 1 {
		return nil, errScimMember{m.Value}
	}
	u, err := s.store.GetUser(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errScimMember{m.Value}
	}
	if err != nil {
		return nil, err
	}
	// A group is of people, and the key manages only unprivileged ones.
	if !groupsHolder(u) || !s.scimGroupsManages(ctx, u) {
		return nil, errScimMember{m.Value}
	}
	return u, nil
}

// scimGroupPlan is what one request asks of a group's members, read whole
// before anything is written, so a request that names one member the key may
// not touch changes nobody (RFC 7644 §3.5.2: a PATCH is atomic).
type scimGroupPlan struct {
	replace     bool // the members become exactly add
	add, remove map[int64]*store.User
	displayName *string
	externalID  *string
}

func newScimGroupPlan() *scimGroupPlan {
	return &scimGroupPlan{add: map[int64]*store.User{}, remove: map[int64]*store.User{}}
}

func (p *scimGroupPlan) adds(u *store.User)  { delete(p.remove, u.ID); p.add[u.ID] = u }
func (p *scimGroupPlan) takes(u *store.User) { delete(p.add, u.ID); p.remove[u.ID] = u }
func (p *scimGroupPlan) only() {
	p.replace, p.add, p.remove = true, map[int64]*store.User{}, map[int64]*store.User{}
}

// removal resolves a member a request takes out. Taking out somebody who is
// not there to take is nothing to do, not an error: a provider removes
// members it has already deleted. A privileged person who holds the group is
// another matter: answering "done" would be untrue, so it is refused.
func (s *Server) scimRemoval(ctx context.Context, g *store.ScimGroup, m scimMemberIn) (*store.User, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(m.Value), 10, 64)
	if err != nil || id < 1 {
		return nil, nil
	}
	u, err := s.store.GetUser(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !slices.Contains(u.Groups, g.Name) {
		return nil, nil
	}
	if !s.scimGroupsManages(ctx, u) {
		return nil, errScimMember{m.Value}
	}
	return u, nil
}

// scimMembersPathRe is RFC 7644's filtered path for one member, the form Okta
// sends and Entra ID sends with its compliance flag:
// members[value eq "12"].
var scimMembersPathRe = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]*)"\s*\]$`)

// scimMemberValues reads a PATCH value that names members: an array of
// {"value": …}, or one such object.
func scimMemberValues(raw json.RawMessage) ([]scimMemberIn, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var many []scimMemberIn
	if json.Unmarshal(raw, &many) == nil {
		return many, nil
	}
	var one scimMemberIn
	if json.Unmarshal(raw, &one) == nil && one.Value != "" {
		return []scimMemberIn{one}, nil
	}
	return nil, fmt.Errorf("members: the value is not a list of members")
}

// planScimGroupPatch reads a PATCH's operations in order into a plan. The
// shapes are RFC 7644 §3.5.2's and the two providers' own: Entra ID's
// {"op":"Add","path":"members","value":[{"value":"12"}]} and its removal by
// value under the same path, Okta's members[value eq "12"] and its
// {"op":"replace","value":{"id":…,"displayName":…}}. An attribute this
// server does not model is skipped, as on /Users; an operation that is not
// one of the three, or members that cannot be read, fail the request.
func (s *Server) planScimGroupPatch(ctx context.Context, g *store.ScimGroup, ops []scimPatchOp) (*scimGroupPlan, error) {
	plan := newScimGroupPlan()
	addAll := func(ms []scimMemberIn) error {
		for _, m := range ms {
			u, err := s.scimMemberUser(ctx, m)
			if err != nil {
				return err
			}
			plan.adds(u)
		}
		return nil
	}
	takeAll := func(ms []scimMemberIn) error {
		for _, m := range ms {
			u, err := s.scimRemoval(ctx, g, m)
			if err != nil {
				return err
			}
			if u != nil {
				plan.takes(u)
			}
		}
		return nil
	}
	for _, op := range ops {
		verb := strings.ToLower(op.Op)
		if verb != "add" && verb != "remove" && verb != "replace" {
			return nil, fmt.Errorf("unsupported operation %s", auditField(op.Op, 32))
		}
		path := strings.TrimSpace(op.Path)
		if len(path) > len(scimGroupSchema) && strings.EqualFold(path[:len(scimGroupSchema)+1], scimGroupSchema+":") {
			path = path[len(scimGroupSchema)+1:]
		}
		switch lower := strings.ToLower(path); {
		case lower == "members":
			ms, err := scimMemberValues(op.Value)
			if err != nil {
				return nil, err
			}
			switch verb {
			case "add":
				err = addAll(ms)
			case "replace":
				plan.only()
				err = addAll(ms)
			case "remove":
				if len(ms) == 0 {
					plan.only() // "remove members": every one of them
				} else {
					err = takeAll(ms)
				}
			}
			if err != nil {
				return nil, err
			}
		case scimMembersPathRe.MatchString(path):
			if verb != "remove" {
				return nil, fmt.Errorf("a member is added under the path members")
			}
			if err := takeAll([]scimMemberIn{{Value: scimMembersPathRe.FindStringSubmatch(path)[1]}}); err != nil {
				return nil, err
			}
		case lower == "displayname" && verb != "remove":
			var v string
			if json.Unmarshal(op.Value, &v) != nil {
				return nil, fmt.Errorf("displayName: the value is not a string")
			}
			plan.displayName = &v
		case lower == "externalid":
			v := ""
			if verb != "remove" && json.Unmarshal(op.Value, &v) != nil {
				return nil, fmt.Errorf("externalId: the value is not a string")
			}
			plan.externalID = &v
		case lower == "" && verb != "remove":
			var in scimGroupIn
			if json.Unmarshal(op.Value, &in) != nil {
				return nil, fmt.Errorf("the value is not an object of attributes")
			}
			if in.DisplayName != nil {
				plan.displayName = in.DisplayName
			}
			if in.ExternalID != nil {
				plan.externalID = in.ExternalID
			}
			if in.Members != nil {
				if verb == "replace" {
					plan.only()
				}
				if err := addAll(*in.Members); err != nil {
					return nil, err
				}
			}
		default:
			// A path this does not read is refused, never skipped: a member
			// removal it did not understand (members[value eq 9], a filter
			// with "or", members[display eq …]) answered 204, and the
			// provider believed the person was out of the group (the review
			// of 2026-12-16).
			return nil, errScimPath(fmt.Sprintf("the path %s is not one this server reads (members, members[value eq \"<id>\"], displayName, externalId)", auditField(path, 128)))
		}
	}
	return plan, nil
}

// errScimPath is a PATCH path the server does not read: SCIM's invalidPath.
type errScimPath string

func (e errScimPath) Error() string { return string(e) }

// scimPlanError answers a plan that could not be made.
func scimPlanError(w http.ResponseWriter, err error) {
	var m errScimMember
	var p errScimPath
	switch {
	case errors.As(err, &p):
		scimTypedError(w, http.StatusBadRequest, "invalidPath", err.Error())
	case errors.As(err, &m):
		scimTypedError(w, http.StatusBadRequest, "invalidValue", err.Error())
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
		scimStoreError(w, err)
	default:
		scimTypedError(w, http.StatusBadRequest, "invalidSyntax", err.Error())
	}
}

// applyScimGroupPlan writes a plan: the group's own attributes first, which
// can be refused and then nothing has changed, then its members, each through
// changeGroups, so each is on record as the key's and a session that a
// change leaves out of reach is ended.
func (s *Server) applyScimGroupPlan(ctx context.Context, key *store.ScimKey, g *store.ScimGroup, plan *scimGroupPlan) (status int, scimType string, err error) {
	display, external := g.DisplayName, g.ExternalID
	if plan.displayName != nil && *plan.displayName != g.DisplayName {
		// The name is what a grant, a membership and a rule's approvers name:
		// renaming a group would detach every one of them, or attach them to
		// another group. How it is written (its capitals) may change.
		if auth.CanonicalGroup(*plan.displayName) != g.Name || validGroupName(*plan.displayName) != nil {
			return http.StatusBadRequest, "mutability", fmt.Errorf("displayName is what grants name and does not change in PAMv2; delete this group and create the new one")
		}
		display = *plan.displayName
	}
	if plan.externalID != nil && *plan.externalID != g.ExternalID {
		if *plan.externalID != "" {
			if err := validName(*plan.externalID); err != nil {
				return http.StatusBadRequest, "invalidValue", fmt.Errorf("externalId %w", err)
			}
		}
		external = *plan.externalID
	}
	if plan.replace {
		current, err := s.scimMembers(ctx, g)
		if err != nil {
			return http.StatusInternalServerError, "", err
		}
		for i := range current {
			if _, stays := plan.add[current[i].ID]; !stays {
				plan.remove[current[i].ID] = &current[i]
			}
		}
	}
	changed := display != g.DisplayName || external != g.ExternalID
	if changed || len(plan.add) > 0 || len(plan.remove) > 0 {
		// Also when only members change: it stamps the group's lastModified.
		if err := s.store.UpdateScimGroup(ctx, g.ID, display, external); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return http.StatusConflict, "uniqueness", fmt.Errorf("a group with this externalId already exists")
			}
			if errors.Is(err, store.ErrNotFound) {
				return http.StatusNotFound, "", fmt.Errorf("no such group")
			}
			return http.StatusInternalServerError, "", err
		}
	}
	if changed {
		_ = s.auditAs(ctx, "scim:"+key.Name, "scim.group_update", fmt.Sprintf("group:%s id:%d display:%s external_id:%s",
			auditField(g.Name, 128), g.ID, auditField(display, 128), auditField(external, 128)))
		g.DisplayName, g.ExternalID = display, external
	}
	actor := "scim:" + key.Name
	// Each change holds the row to the role it was judged by: a person made
	// privileged since is not the key's (FM, the review of 2026-12-16).
	guarded := func(u *store.User) context.Context { return store.WithGroupsRoleGuard(ctx, u.Role) }
	for _, id := range sortedIDs(plan.remove) {
		if _, _, err := s.changeGroups(guarded(plan.remove[id]), actor, plan.remove[id], func(cur []string) []string {
			return slices.DeleteFunc(cur, func(x string) bool { return x == g.Name })
		}); errors.Is(err, store.ErrConflict) {
			return http.StatusConflict, "", errRoleChanged
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return http.StatusInternalServerError, "", err
		}
	}
	for _, id := range sortedIDs(plan.add) {
		tooMany := false
		_, _, err := s.changeGroups(guarded(plan.add[id]), actor, plan.add[id], func(cur []string) []string {
			if slices.Contains(cur, g.Name) {
				return cur
			}
			if len(cur) >= maxRowGroups {
				tooMany = true
				return cur
			}
			return append(cur, g.Name)
		})
		if errors.Is(err, store.ErrNotFound) {
			continue // deleted since the plan was read
		}
		if errors.Is(err, store.ErrConflict) {
			return http.StatusConflict, "", errRoleChanged
		}
		if err != nil {
			return http.StatusInternalServerError, "", err
		}
		if tooMany {
			return http.StatusBadRequest, "invalidValue", fmt.Errorf("members: %q holds %d groups already, the most a person holds", strconv.FormatInt(id, 10), maxRowGroups)
		}
	}
	return 0, "", nil
}

func sortedIDs(m map[int64]*store.User) []int64 {
	ids := make([]int64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// scimApplyError answers a plan that could not be written.
func (s *Server) scimApplyError(w http.ResponseWriter, status int, scimType string, err error) {
	switch {
	case status >= http.StatusInternalServerError:
		s.log.Error("scim group change failed", "err", err)
		scimWriteError(w, status, "internal error")
	case scimType != "":
		scimTypedError(w, status, scimType, err.Error())
	default:
		scimWriteError(w, status, err.Error())
	}
}

// createScimGroup implements POST /scim/v2/Groups. The name is the display
// name in the one spelling, and a second group of that name is a 409, which
// is how a provider that asks first and creates second learns of a group it
// already made. A name already on people's rows is that group: those people
// are its members from the start.
func (s *Server) createScimGroup(w http.ResponseWriter, r *http.Request, key *store.ScimKey) {
	var in scimGroupIn
	if !scimReadJSON(w, r, &in) {
		return
	}
	if in.DisplayName == nil {
		scimTypedError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	name, err := s.rowGroupName(r.Context(), *in.DisplayName)
	if err != nil {
		scimTypedError(w, http.StatusBadRequest, "invalidValue", "displayName "+err.Error())
		return
	}
	g := store.ScimGroup{Name: name, DisplayName: *in.DisplayName, CreatedBy: "scim:" + key.Name}
	if in.ExternalID != nil && *in.ExternalID != "" {
		if err := validName(*in.ExternalID); err != nil {
			scimTypedError(w, http.StatusBadRequest, "invalidValue", "externalId "+err.Error())
			return
		}
		g.ExternalID = *in.ExternalID
	}
	plan := newScimGroupPlan()
	if in.Members != nil {
		for _, m := range *in.Members {
			u, err := s.scimMemberUser(r.Context(), m)
			if err != nil {
				scimPlanError(w, err)
				return
			}
			plan.adds(u)
		}
	}
	if err := s.store.CreateScimGroup(r.Context(), &g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			scimTypedError(w, http.StatusConflict, "uniqueness", "a group with this displayName or externalId already exists")
			return
		}
		scimWriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	detail := fmt.Sprintf("group:%s id:%d", auditField(g.Name, 128), g.ID)
	if g.ExternalID != "" {
		detail += " external_id:" + auditField(g.ExternalID, 128)
	}
	_ = s.auditAs(r.Context(), "scim:"+key.Name, "scim.group_create", detail)
	if status, scimType, err := s.applyScimGroupPlan(r.Context(), key, &g, plan); err != nil {
		s.scimApplyError(w, status, scimType, err)
		return
	}
	res, err := s.scimGroupResource(r.Context(), &g, true)
	if err != nil {
		scimWriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

// replaceScimGroup implements PUT /scim/v2/Groups/{id}: the members become
// the ones the request lists (none, when it lists none), among the people the
// key manages.
func (s *Server) replaceScimGroup(w http.ResponseWriter, r *http.Request, key *store.ScimKey) {
	g, ok := s.scimGroupParam(w, r)
	if !ok {
		return
	}
	var in scimGroupIn
	if !scimReadJSON(w, r, &in) {
		return
	}
	plan := newScimGroupPlan()
	plan.only()
	plan.displayName = in.DisplayName
	external := ""
	if in.ExternalID != nil {
		external = *in.ExternalID
	}
	plan.externalID = &external
	if in.Members != nil {
		for _, m := range *in.Members {
			u, err := s.scimMemberUser(r.Context(), m)
			if err != nil {
				scimPlanError(w, err)
				return
			}
			plan.adds(u)
		}
	}
	if status, scimType, err := s.applyScimGroupPlan(r.Context(), key, g, plan); err != nil {
		s.scimApplyError(w, status, scimType, err)
		return
	}
	res, err := s.scimGroupResource(r.Context(), g, true)
	if err != nil {
		scimWriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// patchScimGroup implements PATCH /scim/v2/Groups/{id}, the request a
// provider sends when somebody joins or leaves a group. It answers 204, as
// Entra ID's and Okta's references both accept: the members of a large group
// are not worth sending back for each one that changed.
func (s *Server) patchScimGroup(w http.ResponseWriter, r *http.Request, key *store.ScimKey) {
	g, ok := s.scimGroupParam(w, r)
	if !ok {
		return
	}
	var in scimPatchIn
	if !scimReadJSON(w, r, &in) {
		return
	}
	plan, err := s.planScimGroupPatch(r.Context(), g, in.Operations)
	if err != nil {
		scimPlanError(w, err)
		return
	}
	if status, scimType, err := s.applyScimGroupPlan(r.Context(), key, g, plan); err != nil {
		s.scimApplyError(w, status, scimType, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteScimGroup implements DELETE /scim/v2/Groups/{id}: the group leaves
// the row of every member the key manages, each on record, and then is gone.
// A grant that names it stays, and gives nothing until somebody is in a
// group of that name again.
func (s *Server) deleteScimGroup(w http.ResponseWriter, r *http.Request, key *store.ScimKey) {
	g, ok := s.scimGroupParam(w, r)
	if !ok {
		return
	}
	plan := newScimGroupPlan()
	plan.only()
	if status, scimType, err := s.applyScimGroupPlan(r.Context(), key, g, plan); err != nil {
		s.scimApplyError(w, status, scimType, err)
		return
	}
	if err := s.store.DeleteScimGroup(r.Context(), g.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		scimWriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	_ = s.auditAs(r.Context(), "scim:"+key.Name, "scim.group_delete", fmt.Sprintf("group:%s id:%d", auditField(g.Name, 128), g.ID))
	w.WriteHeader(http.StatusNoContent)
}
