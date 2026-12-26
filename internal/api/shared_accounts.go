package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// Shared accounts (PAMv2's Phase 18): one account, vaulted once, attached to
// many targets. Each attachment is a credential on its target, so every door
// that opens a credential (the gateway, the database proxy, checkout, reveal,
// the application API, the agents' door) opens it there under the grants of
// that target and no other, and reads the one envelope through
// store.SecretAAD. A rotation through any attachment runs once, at the
// account's home (rotateCredential).

// sharedSecretTypes are the secrets that mean the same on many hosts.
var sharedSecretTypes = map[string]bool{store.SecretTypePassword: true, store.SecretTypeSSHKey: true}

// listSharedAccounts is GET /api/shared-accounts: names, users, homes and how
// many targets hold each; never an envelope.
func (s *Server) listSharedAccounts(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListSharedAccounts(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, all)
}

// createSharedAccount is POST /api/shared-accounts {"name", "username",
// "secret_type", "secret", "home_target_id"}. Like a credential, the row is
// inserted first, for the id its AAD names, then sealed.
func (s *Server) createSharedAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name         string `json:"name"`
		Username     string `json:"username"`
		SecretType   string `json:"secret_type"`
		Secret       string `json:"secret"`
		HomeTargetID *int64 `json:"home_target_id"`
	}
	if !readJSON(w, r, &in) || !checkName(w, "name", in.Name) {
		return
	}
	if in.SecretType == "" {
		in.SecretType = store.SecretTypePassword
	}
	switch {
	case validName(in.Username) != nil:
		writeError(w, http.StatusUnprocessableEntity, "username "+validName(in.Username).Error())
		return
	case !sharedSecretTypes[in.SecretType]:
		writeError(w, http.StatusUnprocessableEntity, `a shared account's secret_type is "password" or "ssh_key"`)
		return
	case in.Secret == "":
		writeError(w, http.StatusUnprocessableEntity, "secret is required")
		return
	}
	home := "-"
	if in.HomeTargetID != nil {
		t, err := s.store.GetTarget(r.Context(), *in.HomeTargetID)
		if err != nil {
			storeError(w, err)
			return
		}
		// Its home is where every rotation of it runs: whoever names one
		// must reach that target.
		if !s.guardPersonalTargetWrite(w, r, t) || !s.gateCredentialAccess(w, r, t, nil, in.Username, "shared_account.create", auth.ActionReach) {
			return
		}
		home = t.Name
	}
	a := &store.SharedAccount{Name: in.Name, Username: in.Username, SecretType: in.SecretType, HomeTargetID: in.HomeTargetID}
	if err := s.store.CreateSharedAccount(r.Context(), a); err != nil {
		storeError(w, err)
		return
	}
	rollback := func() { _ = s.store.DeleteSharedAccount(context.WithoutCancel(r.Context()), a.ID) }
	enc, err := s.vault.Encrypt(r.Context(), in.Secret, store.SharedAccountAAD(a.ID))
	if err != nil {
		rollback()
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}
	if err := s.store.SetSharedAccountSecret(r.Context(), a.ID, enc); err != nil {
		rollback()
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "shared_account.create", fmt.Sprintf("shared_account:%d name:%s user:%s home:%s", a.ID, a.Name, a.Username, home))
	writeJSON(w, http.StatusCreated, a)
}

// deleteSharedAccount is DELETE /api/shared-accounts/{id}: 409 while any
// target holds it; detach by deleting the attachments (credentials) first.
func (s *Server) deleteSharedAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	a, err := s.store.GetSharedAccount(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	ctx, kept := s.keepDeleted(r.Context())
	if err := s.store.DeleteSharedAccount(ctx, id); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "the account is attached to a target; delete its credentials there first")
			return
		}
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "shared_account.delete", fmt.Sprintf("shared_account:%d name:%s", a.ID, a.Name)+keptDetail(kept))
	w.WriteHeader(http.StatusNoContent)
}

// attachSharedAccount is POST /api/shared-accounts/{id}/targets
// {"target_id"}: the account becomes a credential on that target, reached
// under that target's grants alone.
func (s *Server) attachSharedAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		TargetID int64 `json:"target_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	a, err := s.store.GetSharedAccount(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	target, err := s.store.GetTarget(r.Context(), in.TargetID)
	if err != nil {
		storeError(w, err)
		return
	}
	if !secretTypeFitsProtocol(a.SecretType, target.Protocol) {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("a %s account cannot sign in to a %s target", a.SecretType, target.Protocol))
		return
	}
	if !s.guardPersonalTargetWrite(w, r, target) {
		return
	}
	// Attaching opens the account's one secret under this target's grants,
	// so the caller must reach it where it already is: every target that
	// holds it, and its home. Otherwise manage_credentials on a target of
	// one's own would carry another target's secret onto it.
	if !s.gateSharedAccountReach(w, r, a, "shared_account.attach") {
		return
	}
	c, err := s.store.AttachSharedAccount(r.Context(), a.ID, target.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "shared_account.attach", fmt.Sprintf("shared_account:%d name:%s target:%s credential:%d", a.ID, a.Name, target.Name, c.ID))
	writeJSON(w, http.StatusCreated, c)
}

// gateSharedAccountReach writes a 403 and returns false unless the caller may
// reach the account at every target holding it, and at its home, as a
// rotation of any of them would ask. action names the refusal's row.
func (s *Server) gateSharedAccountReach(w http.ResponseWriter, r *http.Request, a *store.SharedAccount, action string) bool {
	creds, err := s.store.ListCredentials(r.Context(), 0, 0, 0)
	if err != nil {
		storeError(w, err)
		return false
	}
	var held []heldAccount
	homeHeld := false
	for i := range creds {
		c := &creds[i]
		if c.SharedAccountID == nil || *c.SharedAccountID != a.ID {
			continue
		}
		t, err := s.store.GetTarget(r.Context(), c.TargetID)
		if err != nil {
			storeError(w, err)
			return false
		}
		homeHeld = homeHeld || (a.HomeTargetID != nil && *a.HomeTargetID == t.ID)
		held = append(held, heldAccount{t, &c.ID, c.Username})
	}
	if a.HomeTargetID != nil && !homeHeld {
		t, err := s.store.GetTarget(r.Context(), *a.HomeTargetID)
		if err != nil {
			storeError(w, err)
			return false
		}
		held = append(held, heldAccount{t, nil, a.Username})
	}
	return s.gateEach(w, r, held, action)
}

// homeAttachment is the attachment of an account at its home, where every
// rotation of it runs.
func (s *Server) homeAttachment(ctx context.Context, accountID int64) (*store.Credential, *store.Target, error) {
	a, err := s.store.GetSharedAccount(ctx, accountID)
	if err != nil {
		return nil, nil, err
	}
	if a.HomeTargetID == nil {
		return nil, nil, fmt.Errorf("%w: shared account %q has no home to rotate at", ErrUnsupported, a.Name)
	}
	t, err := s.store.GetTarget(ctx, *a.HomeTargetID)
	if err != nil {
		return nil, nil, err
	}
	creds, err := s.store.ListCredentials(ctx, t.ID, 0, 0)
	if err != nil {
		return nil, nil, err
	}
	for i := range creds {
		if creds[i].SharedAccountID != nil && *creds[i].SharedAccountID == a.ID {
			return &creds[i], t, nil
		}
	}
	return nil, nil, fmt.Errorf("%w: shared account %q is not attached at its home %s", ErrUnsupported, a.Name, t.Name)
}

// rotateSharedAccount is POST /api/shared-accounts/{id}/rotate: the rotation
// of its home attachment, which every target holding it then injects.
func (s *Server) rotateSharedAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, target, err := s.homeAttachment(r.Context(), id)
	if errors.Is(err, ErrUnsupported) {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	s.rotateAt(w, r, cred, target)
}

// shareCredentialGroup is POST /api/credential-groups/{id}/share {"name",
// "home_target_id", "confirm"}: a group whose members are one account on many
// targets becomes a shared account, as -merge-people made people one, only
// with the operator's consent. Without "confirm": true it changes nothing and
// answers the plan (who would be adopted, what stops it). With it, every
// member is opened, the secrets must agree, the account is sealed once, each
// member's row is adopted (same id, so grants, dependencies and versions keep
// naming it), and the group, now redundant, is deleted.
func (s *Server) shareCredentialGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Name         string `json:"name"`
		HomeTargetID *int64 `json:"home_target_id"`
		Confirm      bool   `json:"confirm"`
	}
	if !readJSON(w, r, &in) || !checkName(w, "name", in.Name) {
		return
	}
	g, err := s.store.GetCredentialGroup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.gateGroup(w, r, g) {
		return
	}
	type planned struct {
		CredentialID int64  `json:"credential_id"`
		Target       string `json:"target"`
		Username     string `json:"username"`
	}
	plan := struct {
		Group    string    `json:"group"`
		Account  string    `json:"account"`
		Username string    `json:"username"`
		Home     string    `json:"home,omitempty"`
		Members  []planned `json:"members"`
		Stops    []string  `json:"stops,omitempty"`
		Done     bool      `json:"done"`
	}{Group: g.Name, Account: in.Name, Members: []planned{}}
	var creds []*store.Credential
	homeHeld := in.HomeTargetID == nil
	for _, cid := range g.Members {
		c, err := s.store.GetCredential(r.Context(), cid)
		if err != nil {
			storeError(w, err)
			return
		}
		t, err := s.store.GetTarget(r.Context(), c.TargetID)
		if err != nil {
			storeError(w, err)
			return
		}
		plan.Members = append(plan.Members, planned{CredentialID: c.ID, Target: t.Name, Username: c.Username})
		switch {
		case plan.Username == "":
			plan.Username = c.Username
		case c.Username != plan.Username:
			plan.Stops = append(plan.Stops, fmt.Sprintf("%s@%s is not %s: one account has one name", c.Username, t.Name, plan.Username))
		}
		if c.SharedAccountID != nil {
			plan.Stops = append(plan.Stops, fmt.Sprintf("%s@%s is already a shared account's", c.Username, t.Name))
		}
		if c.DoubleLockHolder != "" {
			plan.Stops = append(plan.Stops, fmt.Sprintf("%s@%s is double-locked by %s", c.Username, t.Name, c.DoubleLockHolder))
		}
		if in.HomeTargetID != nil && t.ID == *in.HomeTargetID {
			homeHeld, plan.Home = true, t.Name
		}
		creds = append(creds, c)
	}
	if len(creds) < 2 {
		plan.Stops = append(plan.Stops, "a group of fewer than two credentials is not one account on many targets")
	}
	if !homeHeld {
		plan.Stops = append(plan.Stops, "the home is not a member's target")
	}
	if !in.Confirm || len(plan.Stops) > 0 {
		status := http.StatusOK
		if in.Confirm {
			status = http.StatusConflict
		}
		writeJSON(w, status, plan)
		return
	}
	// Every member is opened, so every one is recorded first.
	var secret string
	for i, c := range creds {
		t := plan.Members[i].Target
		if err := s.recordUse(r.Context(), actorFrom(r.Context()), c, t, "share"); err != nil {
			writeError(w, http.StatusServiceUnavailable, "audit log unavailable; nothing was changed")
			return
		}
		plain, err := s.vault.Decrypt(r.Context(), c.SecretEnc, store.SecretAAD(c))
		if err != nil {
			s.audit(r.Context(), "credential.decrypt_failed", fmt.Sprintf("credential:%d target:%s op:share", c.ID, t))
			writeError(w, http.StatusInternalServerError, "vault decrypt failed")
			return
		}
		if i == 0 {
			secret = plain
		} else if subtle.ConstantTimeCompare([]byte(plain), []byte(secret)) != 1 {
			writeError(w, http.StatusConflict, fmt.Sprintf("%s@%s holds another secret: rotate the group first, so its members agree", c.Username, t))
			return
		}
	}
	a := &store.SharedAccount{Name: in.Name, Username: plan.Username, SecretType: creds[0].SecretType, HomeTargetID: in.HomeTargetID}
	if err := s.store.CreateSharedAccount(r.Context(), a); err != nil {
		storeError(w, err)
		return
	}
	enc, err := s.vault.Encrypt(r.Context(), secret, store.SharedAccountAAD(a.ID))
	if err != nil {
		_ = s.store.DeleteSharedAccount(context.WithoutCancel(r.Context()), a.ID)
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}
	if err := s.store.SetSharedAccountSecret(r.Context(), a.ID, enc); err != nil {
		_ = s.store.DeleteSharedAccount(context.WithoutCancel(r.Context()), a.ID)
		storeError(w, err)
		return
	}
	for _, c := range creds {
		if err := s.store.AdoptCredential(r.Context(), a.ID, c.ID); err != nil {
			// What was adopted reads the account, which holds the same secret,
			// so a member left behind still opens; say how far it went.
			s.audit(r.Context(), "shared_account.share_failed", fmt.Sprintf("shared_account:%d group:%d credential:%d", a.ID, g.ID, c.ID))
			storeError(w, err)
			return
		}
	}
	if err := s.store.DeleteCredentialGroup(r.Context(), g.ID); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "shared_account.share", fmt.Sprintf("shared_account:%d name:%s group:%d members:%d", a.ID, a.Name, g.ID, len(creds)))
	plan.Done = true
	writeJSON(w, http.StatusCreated, plan)
}

// rotationAtHome is where a rotation of cred runs: itself, or, for an
// attachment of a shared account, the account's attachment at its home.
func (s *Server) rotationAtHome(ctx context.Context, cred *store.Credential, target *store.Target) (*store.Credential, *store.Target, error) {
	if cred.SharedAccountID == nil {
		return cred, target, nil
	}
	return s.homeAttachment(ctx, *cred.SharedAccountID)
}

// sharedAccountGate refuses what a shared account's attachment cannot take:
// a second lock of its own (DoubleLock seals one row's secret, and the
// account's changes under it), or a credential group (the account already is
// the one secret). It answers false and writes 409 for an attachment.
func sharedAccountGate(w http.ResponseWriter, c *store.Credential, what string) bool {
	if c.SharedAccountID == nil {
		return true
	}
	writeError(w, http.StatusConflict, "a shared account's credential cannot "+what)
	return false
}
