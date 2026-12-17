package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/report"
	"github.com/morandeirachema/pamv2/internal/store"
)

// appHandler is a handler that runs after appAuth has resolved the application.
type appHandler func(w http.ResponseWriter, r *http.Request, app *store.AppKey)

// appAuth authenticates an application bearer key (Phase 24) and invokes next
// with the resolved application, or returns 401. Only the SHA-256 hash of the
// token is stored, so the lookup is over the hash; a disabled app is treated as
// not found (fail-closed).
func (s *Server) appAuth(next appHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearerToken(r)
		if tok == "" {
			writeError(w, http.StatusUnauthorized, "missing application credential")
			return
		}
		// A workload identity (Phase 303): a JWT from the trusted issuer, in
		// place of a stored key. Tried only when workload identity is
		// configured and the credential is JWT-shaped, which a key never is.
		if s.appOIDC != nil && looksLikeJWT(tok) {
			app, err := s.appFromOIDC(r.Context(), tok)
			if err != nil {
				// Why, for the operator; "invalid", for the caller.
				s.log.Warn("application workload token refused", "remote", s.clientIP(r), "why", err.Error())
				s.authFailed(w, r, "app", "invalid application credential")
				return
			}
			setActor(r.Context(), "app:"+app.Name)
			next(w, r.WithContext(context.WithValue(r.Context(), appAuthOIDCKey{}, true)), app)
			return
		}
		app, err := s.store.GetAppKeyByTokenHash(r.Context(), hashHex(tok))
		if err != nil {
			// This surface vends plaintext secrets to machines, so a guessed token
			// must be both throttled and recorded.
			s.authFailed(w, r, "app", "invalid application credential")
			return
		}
		setActor(r.Context(), "app:"+app.Name)
		next(w, r, app)
	}
}

// fetchAppSecret returns the secret of the credential named by the {id} path
// value to an authenticated application, but only if the application has an
// explicit grant for it (default-deny). The secret is decrypted just-in-time and
// the retrieval is audited (never the secret itself). This is the deliberate,
// opt-in Conjur-style secret-delivery path for non-agent applications.
func (s *Server) fetchAppSecret(w http.ResponseWriter, r *http.Request, app *store.AppKey) {
	// Honor the global reveal-disabled kill switch: when an operator has turned off
	// plaintext secret delivery, the application-secrets path is disabled too (it
	// is a secret-delivery path like reveal/checkout/broker-reveal).
	if s.rt().revealDisabled {
		s.auditAs(r.Context(), "app:"+app.Name, "app.secret_denied", "reason:reveal-disabled-by-policy")
		writeError(w, http.StatusForbidden, "secret delivery is disabled by policy")
		return
	}
	credID, ok := idParam(w, r)
	if !ok {
		return
	}
	s.deliverAppSecret(w, r, app, credID, "")
}

// maxAliasLen bounds the alias a caller may ask about — the same cap a name gets
// anywhere else here, so a long path segment cannot become a long audit detail.
const maxAliasLen = 128

// fetchAppSecretByAlias is the same delivery, addressed by the grant's stable
// name instead of a credential row id (Phase 197).
//
// It exists for declarative consumers. An External Secrets Operator SecretStore
// templates `{{ .remoteRef.key }}` into this URL and lives in git, and a
// credential's BIGSERIAL id is not stable across environments, a restore, or a
// delete-and-recreate — so addressing by id makes the manifest wrong the first
// time somebody rebuilds an estate. The alias is resolved WITHIN this app's own
// grants, so resolution and authorization are one lookup.
func (s *Server) fetchAppSecretByAlias(w http.ResponseWriter, r *http.Request, app *store.AppKey) {
	if s.rt().revealDisabled {
		s.auditAs(r.Context(), "app:"+app.Name, "app.secret_denied", "reason:reveal-disabled-by-policy")
		writeError(w, http.StatusForbidden, "secret delivery is disabled by policy")
		return
	}
	alias := r.PathValue("alias")
	if alias == "" || len(alias) > maxAliasLen {
		writeError(w, http.StatusBadRequest, "alias is required and must be at most 128 characters")
		return
	}
	credID, err := s.store.AppCredentialByAlias(r.Context(), app.ID, alias)
	if errors.Is(err, store.ErrNotFound) {
		// 404 means "no such alias for this application", and an External Secrets
		// Operator reads that as "the secret is gone" and applies the
		// ExternalSecret's deletionPolicy: Delete removes the Kubernetes Secret
		// it manages, and Retain, the operator's default, keeps it and reports
		// the ExternalSecret as failed.
		//
		// BE CLEAR ABOUT WHAT THAT COVERS, because two earlier versions of this
		// comment were wrong about it, the second in saying the Secret is always
		// removed (the run on a real operator, PAMv2's Phase 24, is what showed
		// it). The alias lives ON the grant, so REVOKING the grant destroys the
		// alias and this route answers 404: the revocation reaches the cluster,
		// and whether it takes the plaintext out of it is the deployment's
		// choice (deploy/k8s/eso/README.md). What must NOT be read as "gone" is
		// a TRANSIENT refusal — the reveal kill switch, or a credential still
		// granted but unreadable — and those answer 403 in deliverAppSecret
		// above, which deletes nothing under either policy.
		// TestESOStatusContract pins each case on the route it actually applies
		// to.
		s.auditAs(r.Context(), "app:"+app.Name, "app.secret_denied",
			fmt.Sprintf("alias:%s reason:no-such-alias", auditField(alias, maxAliasLen)))
		writeError(w, http.StatusNotFound, "no secret with that alias is granted to this application")
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	s.deliverAppSecret(w, r, app, credID, alias)
}

// deliverAppSecret is the one delivery path both routes share: check the grant,
// refuse a ZSP credential, decrypt, audit fail-closed, then answer.
func (s *Server) deliverAppSecret(w http.ResponseWriter, r *http.Request, app *store.AppKey, credID int64, alias string) {
	allowed, err := s.store.AppMayAccessCredential(r.Context(), app.ID, credID)
	if err != nil {
		storeError(w, err)
		return
	}
	if !allowed {
		// 403, never 404. An External Secrets Operator treats 404 as "deleted" and
		// removes the Kubernetes Secret it manages, so answering 404 for a grant
		// that was REVOKED would let an authorization change delete a running
		// workload's secret. A refusal must read as a refusal.
		s.auditAs(r.Context(), "app:"+app.Name, "app.secret_denied", fmt.Sprintf("credential:%d reason:not-granted", credID))
		writeError(w, http.StatusForbidden, "this application is not granted access to that credential")
		return
	}
	cred, err := s.store.GetCredential(r.Context(), credID)
	if err != nil {
		storeError(w, err)
		return
	}
	// A Zero Standing Privilege credential has no stored secret to deliver.
	if cred.IsZSP() {
		writeError(w, http.StatusUnprocessableEntity, "this credential has no stored secret (zero standing privilege)")
		return
	}
	// A TOTP seed is never delivered as data, to an application either (Phase 298).
	if cred.YieldsCodes() {
		s.auditAs(r.Context(), "app:"+app.Name, "app.secret_denied", fmt.Sprintf("credential:%d reason:totp-seed-is-never-delivered", cred.ID))
		writeError(w, http.StatusUnprocessableEntity, "a TOTP credential yields codes, never its seed")
		return
	}
	// Nor a minting token (PAMv2's Phase 31).
	if cred.MintsTokens() {
		s.auditAs(r.Context(), "app:"+app.Name, "app.secret_denied", fmt.Sprintf("credential:%d reason:minting-token-is-never-delivered", cred.ID))
		writeError(w, http.StatusUnprocessableEntity, "a k8s_token_request credential mints session tokens through the gateway and is never handed out")
		return
	}
	// DoubleLock (Phase 135) promises nobody reads the secret without a
	// second password, and a program has none to give. Without this an
	// administrator could create an application, grant it the credential and
	// read the secret alone (Phase 308). A refusal, so 403: an operator that
	// manages a Kubernetes Secret from this answer must not take it for a
	// deletion.
	if cred.DoubleLockHolder != "" {
		s.auditAs(r.Context(), "app:"+app.Name, "credential.doublelock_denied", fmt.Sprintf("credential:%d target:%d op:app-secret", cred.ID, cred.TargetID))
		writeError(w, http.StatusForbidden, "this credential is DoubleLocked; its secret is never delivered to an application")
		return
	}
	target, err := s.store.GetTarget(r.Context(), cred.TargetID)
	if err != nil {
		storeError(w, err)
		return
	}
	secret, err := s.vault.Decrypt(r.Context(), cred.SecretEnc, store.SecretAAD(cred))
	if err != nil {
		s.auditAs(r.Context(), "app:"+app.Name, "credential.decrypt_failed", fmt.Sprintf("credential:%d target:%s op:app-secret", cred.ID, target.Name))
		writeError(w, http.StatusInternalServerError, "decryption failed")
		return
	}
	// Fail closed: the retrieval must be durably audited before the secret leaves.
	detail := fmt.Sprintf("credential:%d target:%s user:%s", cred.ID, target.Name, cred.Username)
	if alias != "" {
		detail += " alias:" + auditField(alias, maxAliasLen)
	}
	if appAuthedByOIDC(r.Context()) {
		detail += " auth:oidc" // a workload token, not a stored key (Phase 303)
	}
	if !s.mustAuditAs(w, r.Context(), "app:"+app.Name, "app.secret_retrieved", detail) {
		return
	}
	body := map[string]any{
		"credential_id": cred.ID,
		"target":        target.Name,
		"username":      cred.Username,
		"secret_type":   cred.SecretType,
		"secret":        secret,
	}
	if alias != "" {
		body["alias"] = alias
	}
	writeJSON(w, http.StatusOK, body)
}

type appKeyIn struct {
	Name  string `json:"name"`
	Owner string `json:"owner"`
	// OIDCSubject binds the application to a workload identity (Phase 303):
	// the exact `sub` of the OIDC tokens it will present. Such an application
	// is given no key.
	OIDCSubject string `json:"oidc_subject"`
	// OIDCIssuer is which trusted issuer that subject is bound under (Phase
	// 314). Empty means the first one configured.
	OIDCIssuer string `json:"oidc_issuer"`
}

// createAppKey mints a new application identity for an admin; the token is shown
// once and only its SHA-256 hash is stored.
func (s *Server) createAppKey(w http.ResponseWriter, r *http.Request) {
	var in appKeyIn
	if !readJSON(w, r, &in) {
		return
	}
	if !checkName(w, "name", in.Name) {
		return
	}
	// The owner is optional, but it is written into the audit detail
	// ("<name> owner:<owner>"), so a present one is held to the name rule: a
	// colon or a newline in it would forge fields in the record.
	if !checkOptionalName(w, "owner", in.Owner) {
		return
	}
	if in.OIDCSubject != "" {
		switch {
		case s.appOIDC == nil:
			writeError(w, http.StatusUnprocessableEntity, "workload identity is not configured: set PAM_APP_OIDC_ISSUER and PAM_APP_OIDC_AUDIENCE to bind an application to an OIDC subject")
			return
		case !validOIDCSubject(in.OIDCSubject):
			writeError(w, http.StatusUnprocessableEntity, "oidc_subject must be 1 to 512 characters with no whitespace or control characters")
			return
		}
		// Bound under one of the trusted issuers, and stored explicitly from
		// now on, so adding an issuer later never moves this binding (Phase 314).
		if in.OIDCIssuer == "" {
			in.OIDCIssuer = s.appOIDC.first()
		}
		if s.appOIDC.state(in.OIDCIssuer) == nil {
			writeError(w, http.StatusUnprocessableEntity, "oidc_issuer must be one of the trusted issuers: "+strings.Join(s.appOIDC.names(), ", "))
			return
		}
		// One application per issuer and subject. The store's index cannot
		// see that a legacy binding with no issuer means the first one.
		apps, err := s.store.ListAppKeys(r.Context())
		if err != nil {
			storeError(w, err)
			return
		}
		for _, a := range apps {
			if a.OIDCSubject == in.OIDCSubject && s.appOIDC.issuerOf(a) == in.OIDCIssuer {
				writeError(w, http.StatusConflict, "an application is already bound to that subject under that issuer")
				return
			}
		}
	} else if in.OIDCIssuer != "" {
		writeError(w, http.StatusUnprocessableEntity, "oidc_issuer needs an oidc_subject")
		return
	}
	token, err := generateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	k := store.AppKey{Name: in.Name, Owner: in.Owner, TokenHash: hashHex(token), OIDCSubject: in.OIDCSubject, OIDCIssuer: in.OIDCIssuer}
	if err := s.store.CreateAppKey(r.Context(), &k); err != nil {
		storeError(w, err)
		return
	}
	if k.OIDCSubject != "" {
		// A workload-bound application has no key: the token generated above
		// was only ever a unique, unguessable value for the hash column, and
		// is discarded here without being shown to anyone.
		s.audit(r.Context(), "app.create", fmt.Sprintf("%s owner:%s oidc_subject:%s oidc_issuer:%s", k.Name, k.Owner, auditField(k.OIDCSubject, 512), auditField(k.OIDCIssuer, 512)))
		out := map[string]any{
			"id": k.ID, "name": k.Name, "owner": k.Owner, "oidc_subject": k.OIDCSubject, "oidc_issuer": k.OIDCIssuer,
			"note": "This application has no key. It authenticates by presenting an OIDC token from the trusted issuer whose subject is exactly oidc_subject.",
		}
		// Allowed — a team may mean it — but said now, not only when the
		// hygiene report is next read (Phase 311).
		if report.WorkloadSubjectUnpinned(k.OIDCSubject) {
			out["warning"] = "this subject is GitHub's for a pull-request run: it names no branch, tag or environment, so every pull-request workflow in the repository can authenticate as this application. Bind a protected branch (…:ref:refs/heads/main) or an environment (…:environment:NAME) instead."
		}
		writeJSON(w, http.StatusCreated, out)
		return
	}
	s.audit(r.Context(), "app.create", fmt.Sprintf("%s owner:%s", k.Name, k.Owner))
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": k.ID, "name": k.Name, "owner": k.Owner, "token": token,
		"note": "Give this token to the application; only its hash is stored. Prefer HTTPS.",
	})
}

type appGrantIn struct {
	CredentialID int64 `json:"credential_id"`
}

// grantAppSecret authorizes an application to retrieve one credential's secret.
// It needs CapRevealSecret — granting an app a secret is delegating reveal
// access, so only a principal who could reveal the secret itself may hand it out.
func (s *Server) grantAppSecret(w http.ResponseWriter, r *http.Request) {
	appID, ok := idParam(w, r)
	if !ok {
		return
	}
	var in appGrantIn
	if !readJSON(w, r, &in) {
		return
	}
	if in.CredentialID <= 0 {
		writeError(w, http.StatusUnprocessableEntity, "credential_id is required")
		return
	}
	// Enforce the rule this handler's own doc comment states: you may only delegate
	// a secret you could reveal yourself. Without it the grant laundered a secret
	// past every gate reveal obeys — per-target grants, safe membership, the
	// approval window and the vendor contract — because GET /v1/app-secrets/{id}
	// then vends the plaintext on the app's grant alone. With PAM_REQUIRE_APPROVAL
	// set, POST /api/credentials/42/reveal was refused without an approved request
	// while POST /v1/apps/3/grants {"credential_id":42} handed over the same
	// secret with no approval at all.
	cred, target, ok := s.loadCredentialTarget(w, r, in.CredentialID)
	if !ok {
		return
	}
	if !s.gateCredentialAccess(w, r, target, &cred.ID, cred.Username, "app.grant", auth.ActionRetrieve) {
		return
	}
	g := store.AppSecretGrant{AppID: appID, CredentialID: in.CredentialID}
	if err := s.store.GrantAppSecret(r.Context(), &g); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "app.grant", fmt.Sprintf("app:%d credential:%d", appID, in.CredentialID))
	writeJSON(w, http.StatusCreated, g)
}

// ownedAppGrant resolves the {id}/{gid} pair of a grant route and refuses a
// grant that is not the named application's, or one whose credential the
// caller may not retrieve, writing the error itself. The
// route names an application, so the grant must be that application's:
// without this the {id} segment is decorative. setAppGrantAlias once lacked it
// while deleteAppSecretGrant had it — naming grant 14 under app 7 renamed app
// 12's grant and answered 200, handing a DIFFERENT application a stable,
// git-committable name for a credential nobody meant to expose — which is why
// both now resolve the grant here.
func (s *Server) ownedAppGrant(w http.ResponseWriter, r *http.Request) (appID, gid int64, ok bool) {
	appID, ok = idParam(w, r)
	if !ok {
		return 0, 0, false
	}
	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid < 1 {
		writeError(w, http.StatusUnprocessableEntity, "invalid grant id")
		return 0, 0, false
	}
	grants, err := s.store.ListAppSecretGrants(r.Context(), appID)
	if err != nil {
		storeError(w, err)
		return 0, 0, false
	}
	i := slices.IndexFunc(grants, func(g store.AppSecretGrant) bool { return g.ID == gid })
	if i < 0 {
		writeError(w, http.StatusNotFound, "grant not found for this application")
		return 0, 0, false
	}
	// And the caller must be somebody who could have made it. Making a grant
	// is gated on retrieving the credential (grantAppSecret); undoing one, or
	// renaming it, asked only for the reveal_secret capability, so a person
	// whose reach stops at their own safe could take any application's access
	// to any credential away — and behind External Secrets a revoked grant or
	// a cleared alias is a 404 that deletes the workload's Secret (2026-12
	// review). It is the authorization half of the gate only: a revocation
	// does not wait for somebody's approval.
	cred, target, ok := s.loadCredentialTarget(w, r, grants[i].CredentialID)
	if !ok {
		return 0, 0, false
	}
	allowed, err := s.authorizedForCredential(r.Context(), target, &cred.ID, auth.ActionRetrieve)
	if err != nil {
		storeError(w, err)
		return 0, 0, false
	}
	if !allowed {
		s.audit(r.Context(), "app.grant_denied", fmt.Sprintf("app:%d grant:%d target:%s reason:target-policy", appID, gid, target.Name))
		writeError(w, http.StatusForbidden, "not authorized for this grant's credential")
		return 0, 0, false
	}
	return appID, gid, true
}

// deleteAppSecretGrant revokes one of an application's secret grants. The route
// is scoped to the app, so a grant belonging to a different app is not removed.
func (s *Server) deleteAppSecretGrant(w http.ResponseWriter, r *http.Request) {
	appID, gid, ok := s.ownedAppGrant(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteAppSecretGrant(r.Context(), gid); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "app.grant_revoked", fmt.Sprintf("app:%d grant:%d", appID, gid))
	w.WriteHeader(http.StatusNoContent)
}

// setAppGrantAlias names one of an application's grants, or clears the name with
// an empty alias. It is CapRevealSecret rather than CapManageUsers because naming
// a grant is part of deciding what an application may fetch, not part of managing
// identities — the same reasoning that put granting and revoking there.
func (s *Server) setAppGrantAlias(w http.ResponseWriter, r *http.Request) {
	appID, gid, ok := s.ownedAppGrant(w, r)
	if !ok {
		return
	}
	var in struct {
		Alias string `json:"alias"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	alias := strings.TrimSpace(in.Alias)
	if len(alias) > maxAliasLen {
		writeError(w, http.StatusBadRequest, "alias must be at most 128 characters")
		return
	}
	// The alias travels in a URL path segment on the way back in, so keep it to
	// characters that survive one without escaping and without introducing a
	// traversal segment.
	if alias != "" && !validAlias(alias) {
		writeError(w, http.StatusBadRequest,
			"alias may contain only letters, digits, dot, dash and underscore")
		return
	}
	if err := s.store.SetAppGrantAlias(r.Context(), gid, alias); err != nil {
		storeError(w, err)
		return
	}
	action := "app.grant_alias_set"
	if alias == "" {
		action = "app.grant_alias_cleared"
	}
	// The app id belongs in the detail: an alias names one application's access,
	// and a trail that records only the grant cannot answer "which application
	// gained this name" without a second lookup.
	s.audit(r.Context(), action, fmt.Sprintf("app:%d grant:%d alias:%s", appID, gid, auditField(alias, maxAliasLen)))
	writeJSON(w, http.StatusOK, map[string]any{"grant_id": gid, "alias": alias})
}

// validAlias reports whether an alias is safe to carry in a URL path segment. A
// deliberately narrow set: a name that needs escaping to be addressed is a name
// that will be addressed wrongly by somebody, and "." / ".." must never be a
// grant's name.
func validAlias(a string) bool {
	if a == "." || a == ".." {
		return false
	}
	for _, r := range a {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}
