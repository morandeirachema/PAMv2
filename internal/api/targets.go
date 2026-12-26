package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/webproxy"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/expect"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/timeframe"
)

var (
	validOS = map[string]bool{"linux": true, "windows": true}
	// "kubernetes" (Phase 155) is a cluster's API server rather than a host:
	// there is no session to proxy, only discrete, audited kubectl-shaped
	// operations over POST /api/targets/{id}/kubectl.
	validProtocol = map[string]bool{"ssh": true, "winrm": true, "rdp": true, "vnc": true, "postgres": true, "mssql": true, "mysql": true, "web": true, "kubernetes": true, "telnet": true, "tcp": true}
	// "ssh_ca" and "db_zsp" are Zero Standing Privilege credentials (Phase 22,
	// extended to databases in Phase 129): neither stores a secret — the proxy
	// mints a short-lived certificate, or provisions-and-drops an ephemeral
	// database role, just-in-time instead.
	validSecret = map[string]bool{store.SecretTypePassword: true, store.SecretTypeSSHKey: true, store.SecretTypeSSHCA: true, store.SecretTypeDBZSP: true, store.SecretTypeFile: true, store.SecretTypeK8sToken: true, store.SecretTypeK8sTokenRequest: true, store.SecretTypeTOTP: true}
)

// validOverride reports whether v is "" (inherit) or a mode the rank map knows.
// The per-target RDP clipboard overrides (Phase 33 follow-on) must be a real
// mode when set — a typo that silently inherited would read as "this target is
// locked down" while it wasn't — and validity is derived from the SAME rank
// maps the strictest-merge uses, so a mode can never be accepted here yet rank
// as zero (the weakest) there.
func validOverride(rank map[string]int, v string) bool {
	if v == "" {
		return true
	}
	_, ok := rank[v]
	return ok
}

// --- targets ---

type targetIn struct {
	Name            string `json:"name"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	OSType          string `json:"os_type"`
	Protocol        string `json:"protocol"`
	RequireApproval bool   `json:"require_approval"`
	// RequireSessionMFA demands a fresh second factor for every session to the
	// target (Phase 244), strictest-wins with PAM_SESSION_MFA and its safe.
	RequireSessionMFA bool `json:"require_session_mfa"`
	// RequireReason makes every session to the target begin with a typed
	// justification (Phase 301).
	RequireReason bool `json:"require_reason"`
	// Critical makes every connection to the target alert (Phase 277).
	Critical bool `json:"critical"`
	// Scenario is the SEND/EXPECT startup scenario (Phase 279), validated
	// by expect.Parse and stored canonical; ssh and telnet targets only.
	Scenario string `json:"scenario"`
	scenario string
	// Per-target RDP clipboard tightening; "" inherits the global policy and the
	// effective mode is the stricter of the two.
	RDPClipboard      string `json:"rdp_clipboard"`
	RDPClipboardAudit string `json:"rdp_clipboard_audit"`
	// WebLogin is how a web target's vaulted login is made (PAMv2's Phase 30):
	// "basic", "header:<name>" or "form:<path>:<user field>:<password field>".
	WebLogin string `json:"web_login"`
	// Labels are the target's label set (Phase 250). They are an
	// authorization input — a label rule grants or denies every target whose
	// labels match its selector — so they are validated here and stored in
	// canonical form, never as the caller typed them. Omitting the field on a
	// PUT clears the set, like the clipboard overrides, and that reset is
	// audited for the same reason: it can widen access.
	Labels map[string]string `json:"labels"`
	// Rights is the target's sub-protocol allow-set (Phase 270), a comma
	// list of store.AllRights names; empty (or "*") is no narrowing.
	Rights string `json:"rights"`
	rights string
	// labels is the validated canonical form, filled in by validateTargetIn.
	labels string
	// ApprovalTiers is the target's ordered approval chain (Phase 256),
	// validated and canonicalized by validateTargetIn into approvalTiers.
	ApprovalTiers string `json:"approval_tiers"`
	approvalTiers string
	// RequireGrant closes the target to everyone no grant names (finding FZ).
	// It is given at creation; afterwards PUT /api/targets/{id}/require-grant
	// owns it, and an edit that names another value is refused.
	RequireGrant *bool `json:"require_grant"`
}

// validateTargetIn applies the create/update validation rules to in — one
// function shared by both handlers so they can never drift apart (a field
// validated on create but not update would let PUT smuggle in what POST
// refuses). It defaults the port to 22, writes the 422 itself on failure, and
// reports whether the input passed.
func (s *Server) validateTargetIn(w http.ResponseWriter, in *targetIn) bool {
	// A tcp target (PAMv2's Phase 21) is a host and the port its own
	// protocol listens on: there is no default to guess.
	if in.Protocol == "tcp" && in.Port == 0 {
		writeError(w, http.StatusUnprocessableEntity, "a tcp target names its port")
		return false
	}
	if in.Port == 0 {
		// 22 is the historical default (this started as an SSH-only vault);
		// a Kubernetes API server is 6443, and defaulting it to 22 would only
		// ever produce a connection refused on the first brokered call.
		in.Port = 22
		switch in.Protocol {
		case "kubernetes":
			in.Port = 6443
		case "telnet":
			in.Port = 23
		}
	}
	switch {
	case in.Host == "":
		writeError(w, http.StatusUnprocessableEntity, "name and host are required")
	case validName(in.Name) != nil:
		writeError(w, http.StatusUnprocessableEntity, "name "+validName(in.Name).Error())
	case in.Port < 1 || in.Port > 65535:
		writeError(w, http.StatusUnprocessableEntity, "port must be 1-65535")
	case !validOS[in.OSType]:
		writeError(w, http.StatusUnprocessableEntity, `os_type must be "linux" or "windows"`)
	case !validProtocol[in.Protocol]:
		writeError(w, http.StatusUnprocessableEntity, `protocol must be "ssh", "winrm", "rdp", "vnc", "postgres", "mssql", "mysql", "web", "kubernetes", "telnet" or "tcp"`)
	case in.Protocol == "telnet" && !s.telnetEnabled:
		writeError(w, http.StatusUnprocessableEntity, "telnet targets are disabled: telnet carries the credential in cleartext; set PAM_TELNET_ENABLED=true to accept that")
	case in.RequireReason && (in.Protocol == "postgres" || in.Protocol == "mssql" || in.Protocol == "mysql"):
		// A database client has no channel to be asked through, so the
		// database proxies refuse a target that requires a justification.
		// Setting the flag on one would only make it unreachable, later and
		// more confusingly than saying so now.
		writeError(w, http.StatusUnprocessableEntity, "a database target cannot require a justification: a database client has no way to give one")
	case in.Protocol == "web" && webLoginError(in.WebLogin) != nil:
		writeError(w, http.StatusUnprocessableEntity, webLoginError(in.WebLogin).Error())
	case in.Protocol != "web" && in.WebLogin != "":
		writeError(w, http.StatusUnprocessableEntity, "web_login is a web target's")
	case in.Scenario != "" && in.Protocol != "ssh" && in.Protocol != "telnet":
		writeError(w, http.StatusUnprocessableEntity, "a scenario runs on ssh and telnet targets only")
	case !s.protocolAllowed(in.Protocol):
		writeError(w, http.StatusUnprocessableEntity, "protocol "+in.Protocol+" is not allowed by policy")
	case !validOverride(clipboardRank, in.RDPClipboard):
		writeError(w, http.StatusUnprocessableEntity, `rdp_clipboard must be "" (inherit), "allow", "readonly" or "deny"`)
	case !validOverride(clipAuditRank, in.RDPClipboardAudit):
		writeError(w, http.StatusUnprocessableEntity, `rdp_clipboard_audit must be "" (inherit), "off", "meta" or "full"`)
	default:
		labels, err := store.NormalizeLabels(in.Labels)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return false
		}
		in.labels = labels
		rights, err := store.NormalizeRights(in.Rights)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "rights: "+err.Error())
			return false
		}
		in.rights = rights
		tiers, err := store.NormalizeApprovalTiers(in.ApprovalTiers)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return false
		}
		in.approvalTiers = tiers
		sc, err := expect.Parse(in.Scenario)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "scenario: "+err.Error())
			return false
		}
		in.scenario = sc.String()
		return true
	}
	return false
}

// targetFromIn builds the store row both handlers persist.
func targetFromIn(in targetIn) store.Target {
	return store.Target{Name: in.Name, Host: in.Host, Port: in.Port, OSType: in.OSType, Protocol: in.Protocol,
		RequireApproval: in.RequireApproval, RequireSessionMFA: in.RequireSessionMFA, Critical: in.Critical,
		RequireReason: in.RequireReason,
		RDPClipboard:  in.RDPClipboard, RDPClipboardAudit: in.RDPClipboardAudit, Labels: in.labels, ApprovalTiers: in.approvalTiers, Rights: in.rights,
		Scenario: in.scenario, WebLogin: in.WebLogin, RequireGrant: in.RequireGrant != nil && *in.RequireGrant}
}

// webLoginError is why a web target's login setting is refused, or nil.
func webLoginError(s string) error {
	_, err := webproxy.ParseLogin(s)
	return err
}

// rightsDetail renders a target's sub-protocol set for an audit detail
// (Phase 270): what a session there may do is an authorization decision, so
// setting or clearing it is recorded on the target.create/update row.
func rightsDetail(t store.Target) string {
	if t.Rights == "" {
		return ""
	}
	return " rights:" + t.Rights
}

// labelDetail renders a target's labels for an audit detail (Phase 250).
// Labels decide who reaches the target, so both setting and CLEARING them has
// to leave a trace — a PUT that omits the field clears the set, and silently
// dropping every label a deny rule matched on is exactly the edit that must
// not be invisible.
func labelDetail(t store.Target) string {
	if t.Labels == "" {
		return " labels:-"
	}
	return " labels:" + auditField(t.Labels, 255)
}

// clipDetail renders the per-target clipboard overrides for an audit detail,
// "-" for inherit — the overrides are security policy, so setting, tightening
// or clearing one must be visible in the trail (a PUT that omits the fields
// clears them; without this, that reset would leave no forensic trace at all).
func clipDetail(t store.Target) string {
	orDash := func(v string) string {
		if v == "" {
			return "-"
		}
		return v
	}
	// require_session_mfa rides along for the same reason: clearing it lowers
	// what every session to the target must prove (Phase 244).
	// critical rides along too (Phase 277): clearing it silences the alert on
	// every connection, which is exactly the edit an insider would want quiet.
	// The scenario (Phase 279) decides what PAMv1 types into the target
	// with the vaulted secret, so setting or clearing it is recorded too —
	// by its digest, which names the exact script without spelling it out.
	scenario := "-"
	if t.Scenario != "" {
		sum := sha256.Sum256([]byte(t.Scenario))
		scenario = hex.EncodeToString(sum[:])[:16]
	}
	return fmt.Sprintf("clipboard:%s clip_audit:%s require_session_mfa:%t critical:%t scenario:%s require_reason:%t", orDash(t.RDPClipboard), orDash(t.RDPClipboardAudit), t.RequireSessionMFA, t.Critical, scenario, t.RequireReason)
}

// mayTypePassword guards a startup scenario that types ${password} (review
// of 274-280). Whoever writes such a scenario decides what PAMv1 types with
// the vaulted secret — and `send echo ${password}` prints it into the
// writer's own terminal and the recording. So setting or changing one needs
// CapRevealSecret, the capability that could read the secret anyway; a
// target manager without it may still edit a target whose scenario they
// leave as it was.
func (s *Server) mayTypePassword(w http.ResponseWriter, r *http.Request, scenario, current string) bool {
	if scenario == current || !strings.Contains(scenario, expect.Password) {
		return true
	}
	if principalFrom(r.Context()).Can(auth.CapRevealSecret) {
		return true
	}
	s.audit(r.Context(), "authz.denied", r.Method+" "+r.URL.Path+" reason:scenario-types-password")
	writeError(w, http.StatusForbidden, "a scenario that types ${password} needs the reveal capability: it decides what is done with the secret")
	return false
}

// createTarget validates and persists a new target (defaulting the port to 22),
// then audits the creation.
func (s *Server) createTarget(w http.ResponseWriter, r *http.Request) {
	var in targetIn
	if !readJSON(w, r, &in) {
		return
	}
	if !s.validateTargetIn(w, &in) {
		return
	}
	if !s.mayTypePassword(w, r, in.scenario, "") {
		return
	}
	t := targetFromIn(in)
	if err := s.store.CreateTarget(r.Context(), &t); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "target.create", t.Name+" "+clipDetail(t)+labelDetail(t)+rightsDetail(t)+fmt.Sprintf(" require_grant:%t", t.RequireGrant))
	writeJSON(w, http.StatusCreated, t)
}

// listTargets returns a page of the target inventory (?limit=&after= cursor).

// updateTarget edits a target in place — the same validation and authorization
// as create, without the delete + recreate that would cascade away its
// credentials, grants, dependencies and safe assignment. The safe assignment
// itself is not editable here (PUT /api/targets/{id}/safe owns it).
func (s *Server) updateTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in targetIn
	if !readJSON(w, r, &in) {
		return
	}
	if !s.validateTargetIn(w, &in) {
		return
	}
	current, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.mayTypePassword(w, r, in.scenario, current.Scenario) {
		return
	}
	// An edit neither opens nor closes the target. One made from a copy read
	// before a grant expired would open it again without meaning to, so a
	// value that differs is refused rather than ignored.
	if in.RequireGrant != nil && *in.RequireGrant != current.RequireGrant {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf(
			"require_grant is %t on this target: change it with PUT /api/targets/%d/require-grant", current.RequireGrant, id))
		return
	}
	// A protocol-bound credential (ssh_ca, db_zsp, k8s_token) is only ever
	// created on a target whose protocol can serve it (createCredential
	// enforces it); mirror that here, through the SAME table, so an edit
	// cannot strand one on a target no code path can serve it from.
	// Metadata-only is enough — the rule reads SecretType, never a secret.
	creds, err := s.store.ListCredentialsMeta(r.Context(), id, 0, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	if c := strandedByProtocol(creds, in.Protocol); c != nil {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf(
			"target has a %s credential (id %d); it is only valid on %s targets",
			c.SecretType, c.ID, strings.Join(protocolsFor(c.SecretType), " or ")))
		return
	}
	t := targetFromIn(in)
	t.ID = id
	if err := s.store.UpdateTarget(r.Context(), &t); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "target.update", fmt.Sprintf("target:%d name:%s host:%s:%d %s%s%s", t.ID, t.Name, auditField(t.Host, 255), t.Port, clipDetail(t), labelDetail(t), rightsDetail(t)))
	writeJSON(w, http.StatusOK, t)
}

type requireGrantIn struct {
	RequireGrant *bool `json:"require_grant"`
}

// setTargetRequireGrant closes a target to everyone no grant names, or opens
// it again (CapManageTargets, finding FZ). Opening one is what an
// administrator does on purpose: PAMv2 itself only ever closes.
func (s *Server) setTargetRequireGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in requireGrantIn
	if !readJSON(w, r, &in) {
		return
	}
	if in.RequireGrant == nil {
		writeError(w, http.StatusUnprocessableEntity, "require_grant is required: true or false")
		return
	}
	target, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.guardPersonalTargetWrite(w, r, target) {
		return
	}
	if err := s.store.SetTargetRequireGrant(r.Context(), id, *in.RequireGrant); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "target.require_grant_set", fmt.Sprintf("target:%d require_grant:%t", id, *in.RequireGrant))
	w.WriteHeader(http.StatusNoContent)
}

// auditKeptClosed records, once per target, that the store left it requiring a
// grant because what closed it was deleted (finding FZ): the row that tells an
// administrator why a target nobody holds a grant on is not open.
func (s *Server) auditKeptClosed(ctx context.Context, ids []int64, reason string) {
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		s.audit(ctx, "target.require_grant_set", fmt.Sprintf("target:%d require_grant:true reason:%s", id, reason))
	}
}

// targetsClosedBy lists the targets which matches holds for and that do not
// require a grant yet, read before what closes them is deleted. A read that
// fails costs the rows of auditKeptClosed, never the closing, which is the
// store's.
func (s *Server) targetsClosedBy(ctx context.Context, matches func(*store.Target) bool) []int64 {
	targets, err := s.store.ListTargets(ctx, 0, 0)
	if err != nil {
		s.log.Warn("listing the targets a deletion keeps closed failed", "err", err)
		return nil
	}
	var ids []int64
	for i := range targets {
		if !targets[i].RequireGrant && matches(&targets[i]) {
			ids = append(ids, targets[i].ID)
		}
	}
	return ids
}

// getTarget returns a single target by its {id} path value.
func (s *Server) getTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	t, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// deleteTarget removes a target by id (its credentials cascade in the store) and
// audits the deletion.
func (s *Server) deleteTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	target, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.guardPersonalTargetWrite(w, r, target) {
		return
	}
	// Its OAuth logins end at their authorization server first, as a
	// credential's own deletion ends one.
	creds, err := s.store.ListCredentials(r.Context(), id, 0, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	detail, revoked, left := strconv.FormatInt(id, 10), 0, 0
	for i := range creds {
		if creds[i].SecretType != secretTypeOAuthLogin {
			continue
		}
		switch s.revokeLogin(r.Context(), creds[i].ID) {
		case "true":
			revoked++
		case "false":
			left++
		}
	}
	if revoked > 0 {
		detail += fmt.Sprintf(" logins_revoked:%d", revoked)
	}
	if left > 0 {
		detail += fmt.Sprintf(" logins_not_revoked:%d", left)
	}
	ctx, kept := s.keepDeleted(r.Context())
	if err := s.store.DeleteTarget(ctx, id); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "target.delete", detail+keptDetail(kept))
	w.WriteHeader(http.StatusNoContent)
}

// --- target access grants (per-target authorization) ---

type grantIn struct {
	SubjectType string `json:"subject_type"`
	Subject     string `json:"subject"`
	// CredentialID scopes the grant to one credential on the target (Phase
	// 252); omitted is the whole target. It must name a credential that
	// belongs to THIS target — a grant that pointed at another target's
	// credential would gate this target and admit nothing.
	CredentialID *int64 `json:"credential_id,omitempty"`
	// ExpiresAt and TimeFrame bound the grant in time (Phase 240); both
	// optional. ExpiresAt must be in the future; TimeFrame must parse
	// (timeframe.Parse).
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	TimeFrame string     `json:"time_frame,omitempty"`
	// Rights narrows the target's sub-protocol set for this subject (Phase
	// 270); empty is the target's own set.
	Rights string `json:"rights,omitempty"`
	// Justification belongs to a grant to an AI agent (subject type "agent",
	// PAMv2's Phase 5): why it was given. Namespaces are the Kubernetes
	// namespaces a grant on a kubernetes target reaches: an agent's k8s_*
	// tools, and since PAMv2's Phase 31 a person's exec sessions (none named
	// is every namespace).
	Justification string   `json:"justification,omitempty"`
	Namespaces    []string `json:"namespaces,omitempty"`
}

// maxGrantNamespaces bounds the namespaces one grant names, as the agent
// broker bounds its own.
const maxGrantNamespaces = 32

// agentNameRe is an agent's name, as the agent broker makes one: it is part
// of an upstream tool's name (<target>__<tool>), so no underscore.
var agentNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// validGrantLifetime checks a grant's or membership's optional bounds (Phase
// 240), writing the 422 itself. It returns the trimmed frame text.
func validGrantLifetime(w http.ResponseWriter, expiresAt *time.Time, frame string) (string, bool) {
	if expiresAt != nil && !expiresAt.After(time.Now()) {
		writeError(w, http.StatusUnprocessableEntity, "expires_at must be in the future")
		return "", false
	}
	frame = strings.TrimSpace(frame)
	if _, err := timeframe.Parse(frame); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "time_frame: "+err.Error())
		return "", false
	}
	return frame, true
}

// lifetimeDetail renders the optional bounds for an audit detail.
func lifetimeDetail(expiresAt *time.Time, frame string) string {
	d := ""
	if expiresAt != nil {
		d += " expires:" + expiresAt.UTC().Format(time.RFC3339)
	}
	if frame != "" {
		d += " frame:" + auditField(frame, 64)
	}
	return d
}

// createTargetGrant adds a per-target access grant for a user or role (validating
// the subject, and that a role subject is a known role) and audits it.
func (s *Server) createTargetGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in grantIn
	if !readJSON(w, r, &in) {
		return
	}
	switch {
	case in.SubjectType != "user" && in.SubjectType != "role" && in.SubjectType != store.GrantSubjectAgent && in.SubjectType != store.GrantSubjectGroup:
		writeError(w, http.StatusUnprocessableEntity, `subject_type must be "user", "role", "group" or "agent"`)
		return
	case validSubject(in.SubjectType, in.Subject) != nil:
		writeError(w, http.StatusUnprocessableEntity, "subject "+validSubject(in.SubjectType, in.Subject).Error())
		return
	case in.SubjectType == store.GrantSubjectAgent && !agentNameRe.MatchString(in.Subject):
		writeError(w, http.StatusUnprocessableEntity, "an agent's name is lower-case letters, digits and hyphens, 63 at most")
		return
	case in.SubjectType != store.GrantSubjectAgent && in.Justification != "":
		writeError(w, http.StatusUnprocessableEntity, "justification belongs to a grant to an agent")
		return
	case len(in.Namespaces) > maxGrantNamespaces:
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("a grant names %d namespaces at most", maxGrantNamespaces))
		return
	case len(in.Justification) > 500:
		writeError(w, http.StatusUnprocessableEntity, "justification is 500 characters at most")
		return
	}
	for _, ns := range in.Namespaces {
		if validName(ns) != nil {
			writeError(w, http.StatusUnprocessableEntity, "namespace "+validName(ns).Error())
			return
		}
	}
	// A person's grant names namespaces only on a kubernetes target, where
	// they bound the pods an exec session reaches (PAMv2's Phase 31); each is
	// a namespace name, or it would bound nothing.
	if len(in.Namespaces) > 0 && in.SubjectType != store.GrantSubjectAgent {
		t, err := s.store.GetTarget(r.Context(), id)
		if err != nil {
			storeError(w, err)
			return
		}
		if t.Protocol != "kubernetes" {
			writeError(w, http.StatusUnprocessableEntity, "a person's grant names namespaces only on a kubernetes target")
			return
		}
		for _, ns := range in.Namespaces {
			if !k8s.ValidNamespace(ns) {
				writeError(w, http.StatusUnprocessableEntity, "namespace "+strconv.Quote(ns)+" is not a Kubernetes namespace name")
				return
			}
		}
	}
	if in.SubjectType == "role" {
		if _, err := auth.ParseGrantRole(in.Subject); err != nil {
			writeError(w, http.StatusUnprocessableEntity, `subject must be a valid role (admin|user|auditor|approver|agent)`)
			return
		}
	}
	// A direct grant on a target in a personal safe would let a plain target
	// manager reach a private target by granting themselves (2026-08-26 audit,
	// M-5). Same override and same fail-closed check as the safe routes.
	if !s.guardPersonalTarget(w, r, id) {
		return
	}
	frame, ok := validGrantLifetime(w, in.ExpiresAt, in.TimeFrame)
	if !ok {
		return
	}
	credDetail := ""
	if in.CredentialID != nil {
		c, err := s.store.GetCredential(r.Context(), *in.CredentialID)
		if err != nil || c.TargetID != id {
			writeError(w, http.StatusUnprocessableEntity, "credential_id must name a credential on this target")
			return
		}
		credDetail = fmt.Sprintf(" cred:%d cred_user:%s", c.ID, c.Username)
	}
	// The creator is recorded so a certification review can enforce four-eyes:
	// the principal who granted access may not be the one certifying it (Phase 46).
	rights, err := store.NormalizeRights(in.Rights)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "rights: "+err.Error())
		return
	}
	g := store.TargetGrant{TargetID: id, CredentialID: in.CredentialID, SubjectType: in.SubjectType, Subject: subjectName(in.SubjectType, in.Subject), CreatedBy: actorFrom(r.Context()), ExpiresAt: in.ExpiresAt, TimeFrame: frame, Rights: rights,
		Justification: in.Justification, Namespaces: in.Namespaces}
	if err := s.store.CreateTargetGrant(r.Context(), &g); err != nil {
		storeError(w, err)
		return
	}
	rightsDetail := ""
	if rights != "" {
		rightsDetail = " rights:" + rights
	}
	if len(g.Namespaces) > 0 {
		rightsDetail += " namespaces:" + auditField(strings.Join(g.Namespaces, ","), 400)
	}
	s.audit(r.Context(), "grant.create", fmt.Sprintf("target:%d %s:%s", id, g.SubjectType, g.Subject)+credDetail+lifetimeDetail(in.ExpiresAt, frame)+rightsDetail)
	writeJSON(w, http.StatusCreated, g)
}

// deleteTargetGrant removes a target access grant by its {gid} path value and
// audits it.
func (s *Server) deleteTargetGrant(w http.ResponseWriter, r *http.Request) {
	tid, ok := idParam(w, r)
	if !ok {
		return
	}
	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid < 1 {
		writeError(w, http.StatusUnprocessableEntity, "invalid grant id")
		return
	}
	// The route is scoped to a target — only delete the grant if it belongs to
	// that target, so DELETE /targets/1/grants/5 cannot remove target 2's grant.
	grants, err := s.store.ListTargetGrants(r.Context(), tid)
	if err != nil {
		storeError(w, err)
		return
	}
	var revoked *store.TargetGrant
	for i := range grants {
		if grants[i].ID == gid {
			revoked = &grants[i]
			break
		}
	}
	if revoked == nil {
		writeError(w, http.StatusNotFound, "grant not found for this target")
		return
	}
	if err := s.store.DeleteTargetGrant(r.Context(), gid); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "grant.delete", fmt.Sprintf("target:%d grant:%d", tid, gid))
	// Cut any in-flight session the revoked *user* holds to this target (their
	// sessions to other still-authorized targets are left running). A revoked
	// *role* grant only affects new connections — the registry doesn't carry each
	// session actor's role set, so role-grant sessions aren't matched here.
	if revoked.SubjectType == "user" && s.sessions != nil {
		if t, terr := s.store.GetTarget(r.Context(), tid); terr == nil {
			killed := s.sessions.KillByActorTarget(revoked.Subject, t.Name)
			// Unconditional: killed == 0 in HA usually means "hosted elsewhere".
			s.audit(r.Context(), "session.killed", fmt.Sprintf("user:%s target:%s killed_here:%d reason:grant-revoked", revoked.Subject, t.Name, killed))
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// authorizedForTarget reports whether the caller may connect to a target under
// its access grants. A safe-scoped target (target.SafeID set) is default-deny
// when no grant matches; an ungated target is open to any connect-capable caller.
// When the target's safe is Personal (Phase 139) and the caller is admitted
// specifically via CapUnlimitedVaultAccess rather than ordinary membership,
// that use is audited loudly — safe.personal_override_used — mirroring how
// break-glass access always is.
//
// act (Phase 246) names what the caller is about to do: a safe membership
// admits only the actions its permissions carry, so a use-only member reaches
// the proxies and not the secret, and a retrieve-only member the reverse.
func (s *Server) authorizedForTarget(ctx context.Context, target *store.Target, act auth.Action) (bool, error) {
	return s.authorizedForCredential(ctx, target, nil, act)
}

// authorizedForCredential is authorizedForTarget for a request about ONE
// credential (Phase 252): a grant scoped to another credential on the target
// does not admit it. credID nil is the whole target.
func (s *Server) authorizedForCredential(ctx context.Context, target *store.Target, credID *int64, act auth.Action) (bool, error) {
	grants, err := s.store.EffectiveTargetGrants(ctx, target.ID)
	if err != nil {
		return false, err
	}
	personal, err := store.EffectiveSafePersonal(ctx, s.store, target)
	if err != nil {
		return false, err
	}
	principal := principalFrom(ctx)
	var ok bool
	if credID != nil {
		ok = auth.CanAccessCredentialAt(principal, grants, *credID, target.NeedsGrant(), personal, s.rt().ungated, time.Now(), act)
	} else {
		ok = auth.CanAccessTargetAt(principal, grants, target.NeedsGrant(), personal, s.rt().ungated, time.Now(), act)
	}
	if ok && principal.PersonalOverrideUsed(personal) {
		s.audit(ctx, "safe.personal_override_used", "target:"+target.Name)
	}
	return ok, nil
}

// credentialScopeGate re-runs the target decision for the credential a path
// picked AFTER its target-level gate (WinRM, kubectl — they choose the
// credential themselves rather than take it from the caller), so a grant
// scoped to another credential on the target does not admit this one (Phase
// 252). Writes the 403 and audits deniedAction on refusal.
func (s *Server) credentialScopeGate(w http.ResponseWriter, r *http.Request, target *store.Target, cred *store.Credential, deniedAction string) bool {
	ok, err := s.authorizedForCredential(r.Context(), target, &cred.ID, auth.ActionUse)
	if err != nil {
		storeError(w, err)
		return false
	}
	if !ok {
		s.audit(r.Context(), deniedAction, fmt.Sprintf("target:%s cred_user:%s reason:credential-scope", target.Name, cred.Username))
		writeError(w, http.StatusForbidden, "not authorized for this credential")
		return false
	}
	return true
}

// gateCredentialAccess enforces the per-target grant and four-eyes approval gates
// that guard EVERY credential-access path — the SSH/WinRM/RDP connect paths and,
// equally, reveal and checkout. credID is the credential the request is about
// (nil for a target-level request), so a grant scoped to another credential
// does not admit it (Phase 252). `account` is the login account the caller will
// use (for the vendor contract gate; "" = any). It writes a 403 and returns
// false when the caller may not reach the target. action names the audited denial.
func (s *Server) gateCredentialAccess(w http.ResponseWriter, r *http.Request, target *store.Target, credID *int64, account, action string, act auth.Action) bool {
	return s.gateTargetAccess(w, r, target, credID, account, action, act, false, nil)
}

// gateSecretDelivery is gateCredentialAccess for the paths that put access
// itself in the caller's hands — a revealed or checked-out secret, an operator
// SSH certificate — and so also demand the per-session second factor (Phase
// 244), between target authorization and the approval gate: after, so a
// caller who may not reach the target spends no ticket; before, so a missing
// factor never burns a single-use approval. The same order admit() keeps.
func (s *Server) gateSecretDelivery(w http.ResponseWriter, r *http.Request, target *store.Target, credID *int64, account, action string, act auth.Action) bool {
	return s.gateTargetAccess(w, r, target, credID, account, action, act, true, nil)
}

// gateOperatorCert is gateSecretDelivery for an operator SSH certificate,
// which also takes the session's typed justification where the target
// requires one (Phase 301, closed for this door in Phase 308). A certificate
// is the one artifact that reaches a target off-proxy, so without this a
// target that requires a reason was reachable without one. The reason is
// asked after the second factor and before the approval gate, as on every
// other door: a missing reason spends no approval. It returns the reason as
// it will be recorded ("" when none was given and none is needed).
func (s *Server) gateOperatorCert(w http.ResponseWriter, r *http.Request, target *store.Target, credID *int64, account, action string) (string, bool) {
	reason := ""
	ok := s.gateTargetAccess(w, r, target, credID, account, action, auth.ActionUse, true, func() bool {
		var given bool
		reason, given = s.connectReasonGate(w, r, target, action+"_denied", r.Header.Get(connectReasonHeader))
		return given
	})
	return reason, ok
}

// gateTargetAccess is the shared body of the gates above. beforeApproval,
// when not nil, is one more gate run between the second factor and the
// approval gate; it writes its own refusal.
func (s *Server) gateTargetAccess(w http.ResponseWriter, r *http.Request, target *store.Target, credID *int64, account, action string, act auth.Action, sessionMFA bool, beforeApproval func() bool) bool {
	if !s.gateReach(w, r, target, credID, action, act) {
		return false
	}
	if sessionMFA && !s.sessionMFAGate(w, r, target, action+"_denied", action) {
		return false
	}
	if beforeApproval != nil && !beforeApproval() {
		return false
	}
	if !s.gateApproval(w, r, target) {
		return false
	}
	// Vendor contract gate (Phase 29): a vendor reaches the target only in-contract.
	return s.vendorGate(w, r, target, account, action+"_denied")
}

// gateReach is the grants' half of gateTargetAccess.
func (s *Server) gateReach(w http.ResponseWriter, r *http.Request, target *store.Target, credID *int64, action string, act auth.Action) bool {
	ok, err := s.authorizedForCredential(r.Context(), target, credID, act)
	if err != nil {
		storeError(w, err)
		return false
	}
	if !ok {
		s.audit(r.Context(), action+"_denied", "target:"+target.Name+" reason:target-policy")
		writeError(w, http.StatusForbidden, "not authorized for this target")
	}
	return ok
}

// gateApproval is the approval's half of gateTargetAccess. It may spend a
// single-use approval, so a request asks it once for each target.
func (s *Server) gateApproval(w http.ResponseWriter, r *http.Request, target *store.Target) bool {
	ok, err := s.enforceApproval(r.Context(), target)
	if err != nil {
		storeError(w, err)
		return false
	}
	if !ok {
		s.audit(r.Context(), "access.denied", "target:"+target.Name+" reason:approval-required")
		writeError(w, http.StatusForbidden, "access requires an approved access request")
	}
	return ok
}

// heldAccount is an account at a target that an action would change: a
// credential's, or, with no credID, one no credential holds there.
type heldAccount struct {
	target  *store.Target
	credID  *int64
	account string
}

// gateEach is gateCredentialAccess for one action on several accounts. Each
// is asked for its own grants and vendor contract, and only when all of them
// pass is each target asked, once, for its approval: an approval may be good
// for one use, so asking twice would refuse who holds one (finding FV), and
// asking early would spend it on a request that is refused.
func (s *Server) gateEach(w http.ResponseWriter, r *http.Request, held []heldAccount, action string) bool {
	for _, h := range held {
		if !s.gateReach(w, r, h.target, h.credID, action, auth.ActionReach) || !s.vendorGate(w, r, h.target, h.account, action+"_denied") {
			return false
		}
	}
	asked := map[int64]bool{}
	for _, h := range held {
		if asked[h.target.ID] {
			continue
		}
		asked[h.target.ID] = true
		if !s.gateApproval(w, r, h.target) {
			return false
		}
	}
	return true
}

// --- credentials ---
