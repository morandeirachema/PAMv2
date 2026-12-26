package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/dbexec"
	"github.com/morandeirachema/pamv2/internal/agents/httpexec"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/mssqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/mysqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/oauthcc"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/winrmexec"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// nameRE is the shape of a target or agent name. Lowercase, digits and hyphens
// only: a target name is also a policy value and half of an upstream tool
// name (`<target>__<tool>`, Phase 5), so it may not contain `_`, and it must
// be unambiguous in a YAML file.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// headerNameRE is the shape of an HTTP header name for a header credential.
var headerNameRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// storeErrorMessage renders a store failure for a client: the sentinel cases
// get their meaning, anything else is logged and answered with the fixed prefix
// alone, so driver text never reaches a caller (gap G29).
func (s *Server) storeErrorMessage(err error, prefix string) string {
	switch {
	case errors.Is(err, store.ErrConflict):
		return prefix + ": already exists"
	case errors.Is(err, store.ErrNotFound):
		return prefix + ": not found"
	}
	s.log.Error("store error", "op", prefix, "err", err)
	return prefix
}

// maxAgentKeyDays bounds an agent key's lifetime (ten years).
const maxAgentKeyDays = 3650

// usernameRE is the shape of a human username.
var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// newToken returns a fresh person's token, in the server's format
// (auth.NewPersonToken, `pamt_`; PAMv2's Phase 11). Tokens issued before are
// 43 characters of URL-safe base64 and still work: a token is looked up by
// its hash.
func newToken() (string, error) { return auth.NewPersonToken() }

// newAgentKey returns a fresh agent key (auth.NewAgentKey, `pama_`; PAMv2's
// Phase 11), which a secret scanner can recognise. Keys issued before keep
// working, for the same reason.
func newAgentKey() (string, error) { return auth.NewAgentKey() }

// --- targets ---

func (s *Server) listTargets(w http.ResponseWriter, r *http.Request) {
	ts, err := s.store.ListTargets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, ts)
}

func (s *Server) getTarget(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) createTarget(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		URL      string `json:"url"`
		Database string `json:"database"`
		// Allow: kind http only, one "METHOD /path/pattern" per entry (Phase 33).
		Allow []string `json:"allow"`
		// CA: kinds k8s, winrm and mssql, the PEM bundle the API server's,
		// the host's or the database server's certificate must chain to
		// (Phases 40, 41, 42); empty trusts the system roots.
		CA string `json:"ca"`
		// UserLogin: kinds mcp and http, the target takes each session user's
		// own OAuth login instead of one credential for every agent (Phase 48).
		UserLogin bool `json:"user_login"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if !nameRE.MatchString(in.Name) {
		writeError(w, http.StatusBadRequest, "name must match ^[a-z0-9][a-z0-9-]{0,62}$")
		return
	}
	if in.Kind == "" {
		in.Kind = store.TargetKindSSH
	}
	t := store.Target{Name: in.Name, Kind: in.Kind}
	switch in.Kind {
	case store.TargetKindSSH:
		if in.Host == "" {
			writeError(w, http.StatusBadRequest, "host is required for an ssh target")
			return
		}
		if in.Port == 0 {
			in.Port = 22
		}
		if in.Port < 1 || in.Port > 65535 {
			writeError(w, http.StatusBadRequest, "port must be 1-65535")
			return
		}
		t.Host, t.Port = in.Host, in.Port
	case store.TargetKindPostgres:
		if in.Host == "" || strings.TrimSpace(in.Database) == "" {
			writeError(w, http.StatusBadRequest, "host and database are required for a postgres target")
			return
		}
		if in.Port == 0 {
			in.Port = 5432
		}
		if in.Port < 1 || in.Port > 65535 {
			writeError(w, http.StatusBadRequest, "port must be 1-65535")
			return
		}
		t.Host, t.Port, t.Database = in.Host, in.Port, strings.TrimSpace(in.Database)
	case store.TargetKindMSSQL:
		// A SQL Server database (Phase 42), reached on its TCP port: a named
		// instance is named by that port, never resolved through the SQL
		// Server Browser. The CA gets the connector's own rule.
		in.Database = strings.TrimSpace(in.Database)
		switch {
		case !mssqlexec.ValidHost(in.Host):
			writeError(w, http.StatusBadRequest, "host (an IP address or a DNS name: no instance, port or path) is required for an mssql target")
			return
		case in.Database == "" || len(in.Database) > 128 || strings.ContainsFunc(in.Database, unicode.IsControl):
			writeError(w, http.StatusBadRequest, "database (1–128 characters) is required for an mssql target")
			return
		}
		if in.Port == 0 {
			in.Port = 1433
		}
		if in.Port < 1 || in.Port > 65535 {
			writeError(w, http.StatusBadRequest, "port must be 1-65535")
			return
		}
		if err := mssqlexec.ValidateCA([]byte(in.CA)); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.Host, t.Port, t.Database, t.CA = in.Host, in.Port, in.Database, in.CA
	case store.TargetKindMySQL:
		// A MySQL database (PAMv2's Phase 29), on its TCP port, over TLS; the
		// CA, when given, verifies it.
		in.Database = strings.TrimSpace(in.Database)
		switch {
		case !mysqlexec.ValidHost(in.Host):
			writeError(w, http.StatusBadRequest, "host (an IP address or a DNS name) is required for a mysql target")
			return
		case len(in.Database) > 64 || strings.ContainsFunc(in.Database, unicode.IsControl):
			writeError(w, http.StatusBadRequest, "database is at most 64 characters")
			return
		}
		if in.Port == 0 {
			in.Port = 3306
		}
		if in.Port < 1 || in.Port > 65535 {
			writeError(w, http.StatusBadRequest, "port must be 1-65535")
			return
		}
		if err := mssqlexec.ValidateCA([]byte(in.CA)); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.Host, t.Port, t.Database, t.CA = in.Host, in.Port, in.Database, in.CA
	case store.TargetKindMCP:
		in.URL = strings.TrimSpace(in.URL)
		if in.URL == "" {
			writeError(w, http.StatusBadRequest, "url is required for an mcp target")
			return
		}
		// Validate the URL the way the gateway will: scheme and plaintext policy.
		if _, err := mcp.NewClient(s.opts.Upstream, in.URL, nil); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.URL = in.URL
	case store.TargetKindHTTP:
		// The base URL gets the gateway's scheme rule (the injected credential
		// travels on it), and the allow list is parsed exactly as http_call
		// will parse it, so a target that exists is a target that can be used.
		base, err := httpexec.ValidateBase(in.URL, s.opts.Upstream.AllowHTTP)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		allow := make([]string, 0, len(in.Allow))
		for _, e := range in.Allow {
			allow = append(allow, strings.Join(strings.Fields(e), " "))
		}
		if _, err := httpexec.ParseAllow(allow); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.URL, t.Allow = base.String(), allow
	case store.TargetKindK8s:
		// The URL and the CA get the client's own rules (Phase 40): https
		// only, whatever PAM_UPSTREAM_ALLOW_HTTP says, since the vaulted
		// token rides on every request.
		u, err := k8s.ValidateURL(strings.TrimSpace(in.URL))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := k8s.ValidateCA([]byte(in.CA)); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.URL, t.CA = u, in.CA
	case store.TargetKindWinRM:
		// WinRM over HTTPS only (Phase 41): Basic authentication carries the
		// password in every request, so there is no plaintext switch.
		u, err := winrmexec.ValidateEndpoint(in.URL)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := winrmexec.ValidateCA([]byte(in.CA)); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		t.URL, t.CA = u, in.CA
	default:
		writeError(w, http.StatusBadRequest, "kind must be ssh, postgres, mssql, mysql, mcp, http, k8s or winrm")
		return
	}
	if len(in.Allow) > 0 && t.Kind != store.TargetKindHTTP {
		writeError(w, http.StatusBadRequest, "allow applies to an http target only")
		return
	}
	if in.CA != "" && t.Kind != store.TargetKindK8s && t.Kind != store.TargetKindWinRM && t.Kind != store.TargetKindMSSQL && t.Kind != store.TargetKindMySQL {
		writeError(w, http.StatusBadRequest, "ca applies to a k8s, winrm or mssql target only")
		return
	}
	if in.UserLogin && t.Kind != store.TargetKindMCP && t.Kind != store.TargetKindHTTP {
		writeError(w, http.StatusBadRequest, "user_login applies to an mcp or http target only")
		return
	}
	t.UserLogin = in.UserLogin
	if err := s.store.CreateTarget(r.Context(), &t); err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot create target"))
		return
	}
	p := principalFrom(r.Context())
	detail := fmt.Sprintf("target:%s kind:%s id:%d url:%s", t.Name, t.Kind, t.ID, broker.Field(t.URL, 120))
	if t.Kind == store.TargetKindHTTP {
		detail += " allow:" + broker.Field(strings.Join(t.Allow, ", "), 400)
	}
	if t.Kind == store.TargetKindK8s || t.Kind == store.TargetKindWinRM || t.Kind == store.TargetKindMSSQL || t.Kind == store.TargetKindMySQL {
		detail += " ca:" + caOf(t.CA)
	}
	if t.UserLogin {
		detail += " user_login:true"
	}
	s.audit(r.Context(), p.Name, "target.create", detail)
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) deleteTarget(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.store.GetTarget(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	creds, _ := s.store.ListCredentials(r.Context(), id)
	// Its OAuth logins end at their authorization server too (Phase 48): once
	// the rows are gone there is no refresh token left to revoke with.
	revoked, left := 0, 0
	for i := range creds {
		switch s.revokeLogin(r.Context(), &creds[i]) {
		case "true":
			revoked++
		case "false":
			left++
		}
	}
	ctx, kept := s.keepDeleted(r.Context(), principalFrom(r.Context()).Name)
	if err := s.store.DeleteTarget(ctx, id); err != nil {
		writeError(w, storeStatus(err), "cannot delete target")
		return
	}
	// Its brokered tools go with it on this replica now; the pin fingerprint
	// moved, so every other replica drops them at its next request (gap G2).
	if t.Kind == store.TargetKindMCP && s.opts.Broker != nil {
		s.registerUpstreamTools(t, nil)
	}
	for _, c := range creds {
		s.minter.Forget(mintKey(c.ID)) // minted tokens die with the registration (Phase 27)
	}
	p := principalFrom(r.Context())
	detail := fmt.Sprintf("target:%s kind:%s id:%d", t.Name, t.Kind, id)
	if revoked > 0 {
		detail += fmt.Sprintf(" logins_revoked:%d", revoked)
	}
	if left > 0 {
		detail += fmt.Sprintf(" logins_not_revoked:%d", left)
	}
	s.audit(r.Context(), p.Name, "target.delete", detail+keptDetail(kept))
	w.WriteHeader(http.StatusNoContent)
}

// --- credentials ---

func (s *Server) listCredentials(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.store.GetTarget(r.Context(), id); err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	cs, err := s.store.ListCredentials(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	// Credential.SecretEnc is json:"-": this listing cannot carry the
	// ciphertext even by mistake.
	writeJSON(w, http.StatusOK, cs)
}

func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) {
	targetID, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		Username   string `json:"username"`
		Kind       string `json:"kind"`
		HeaderName string `json:"header_name"`
		// TokenURL, ClientID and Scope: kind oauth_client (Phase 27); the
		// secret is then the client secret.
		TokenURL string `json:"token_url"`
		ClientID string `json:"client_id"`
		Scope    string `json:"scope"`
		// Auth and Issuer: an oauth_client that authenticates with a key
		// instead of a secret (Phase 63). Auth is then private_key_jwt and
		// Issuer the authorization server's issuer identifier, which each
		// assertion is addressed to; no secret is given, and none is held.
		Auth   string `json:"auth"`
		Issuer string `json:"issuer"`
		// Template: kind ephemeral_role (Phase 35), the role a per-call login
		// joins; the secret is then the administrative role's password. On an
		// mssql target (Phase 42), the read-only user a password credential's
		// read_only statements run as.
		Template string `json:"template"`
		Secret   string `json:"secret"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.store.GetTarget(r.Context(), targetID)
	if err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	if in.Kind == "" {
		if t.Kind == store.TargetKindMCP || t.Kind == store.TargetKindHTTP || t.Kind == store.TargetKindK8s {
			in.Kind = store.CredBearer
		} else {
			in.Kind = store.CredPassword
		}
	}
	// A login is opened by a consent, never by a secret in a request, and a
	// target that takes each user's own login holds nothing else (Phase 48).
	if in.Kind == store.CredOAuthLogin {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("an oauth_login credential is made by a login: POST /api/targets/%d/oauth/start", t.ID))
		return
	}
	if t.UserLogin {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("this target takes each user's own login (user_login): POST /api/targets/%d/oauth/start with the user", t.ID))
		return
	}
	// A client that signs its assertions holds no secret (Phase 63); every
	// other credential is one.
	keyed := in.Kind == store.CredOAuthClient && in.Auth == oauthcc.AuthPrivateKeyJWT
	switch {
	case in.Auth != "" && !keyed:
		writeError(w, http.StatusBadRequest, "auth applies to an oauth_client credential and takes private_key_jwt (leave it out for a client secret)")
		return
	case in.Issuer != "" && !keyed:
		writeError(w, http.StatusBadRequest, "issuer applies to an oauth_client credential with auth private_key_jwt")
		return
	case keyed && in.Secret != "":
		writeError(w, http.StatusBadRequest, "a private_key_jwt client holds no secret: leave secret out")
		return
	case !keyed && in.Secret == "":
		writeError(w, http.StatusBadRequest, "secret is required")
		return
	}
	if in.Kind != store.CredOAuthClient {
		in.TokenURL, in.ClientID, in.Scope = "", "", "" // registration fields belong to oauth_client only
	}
	var publicKey, caFingerprint string
	if in.Kind != store.CredEphemeralRole && in.Kind != store.CredK8sTokenRequest && t.Kind != store.TargetKindMSSQL {
		in.Template = ""
	}
	switch t.Kind {
	case store.TargetKindSSH:
		switch {
		case in.Kind != store.CredPassword && in.Kind != store.CredSSHKey && in.Kind != store.CredSSHCA:
			writeError(w, http.StatusBadRequest, "an ssh target takes a password, ssh_key or ssh_ca credential")
			return
		case in.Username == "":
			writeError(w, http.StatusBadRequest, "username is required")
			return
		case in.Kind == store.CredSSHKey && !strings.Contains(in.Secret, "PRIVATE KEY"):
			writeError(w, http.StatusBadRequest, "an ssh_key credential must be a PEM private key")
			return
		}
		if in.Kind == store.CredSSHCA {
			// The authority must be able to sign before it is sealed, and its
			// public half is kept beside it for the hosts that will trust it
			// (Phase 34): the only moment outside a call the private key is
			// in hand, so the only moment it is derived.
			line, fp, err := sshexec.CAPublicKey(in.Secret)
			if err != nil {
				writeError(w, http.StatusBadRequest, "an ssh_ca credential must be an unencrypted ed25519, ECDSA or RSA (2048+) private key: "+err.Error())
				return
			}
			publicKey, caFingerprint = line, fp
		}
	case store.TargetKindPostgres:
		switch {
		case in.Kind != store.CredPassword && in.Kind != store.CredEphemeralRole:
			writeError(w, http.StatusBadRequest, "a postgres target takes a password or ephemeral_role credential")
			return
		case in.Username == "":
			writeError(w, http.StatusBadRequest, "username (the database role) is required")
			return
		case in.Kind == store.CredEphemeralRole && !dbexec.ValidTemplate(in.Template):
			writeError(w, http.StatusBadRequest, "template (the role each call's login joins: a plain identifier, not a pg_ role) is required for an ephemeral_role credential")
			return
		case in.Kind == store.CredEphemeralRole && in.Template == in.Username:
			writeError(w, http.StatusBadRequest, "template must differ from the administrative username")
			return
		}
	case store.TargetKindMySQL:
		// A MySQL account's password (PAMv2's Phase 29): read_only is the
		// server's read-only transaction, so no second user is needed.
		//
		// Or (PAMv2's Phase 34) an ephemeral_role: an administrative login
		// that makes, per call, an account holding the template role, and
		// drops it, as SQL Server's per-call logins are.
		switch {
		case in.Kind != store.CredPassword && in.Kind != store.CredEphemeralRole:
			writeError(w, http.StatusBadRequest, "a mysql target takes a password or ephemeral_role credential")
			return
		case in.Kind == store.CredEphemeralRole && (in.Username == "" || len(in.Username) > 80 || strings.ContainsFunc(in.Username, unicode.IsControl)):
			writeError(w, http.StatusBadRequest, "username (the administrative login that makes each call's account) is required for an ephemeral_role credential")
			return
		case in.Kind == store.CredEphemeralRole && !mysqlacct.ValidTemplate(in.Template):
			writeError(w, http.StatusBadRequest, "template (the role each call's account is made with: a plain identifier of at most 32 characters, not beginning with pam_) is required for an ephemeral_role credential")
			return
		case in.Kind == store.CredEphemeralRole && strings.EqualFold(in.Template, in.Username):
			writeError(w, http.StatusBadRequest, "template must differ from the administrative login")
			return
		}
	case store.TargetKindMSSQL:
		// A SQL login's password (Phase 42), and the read-only user its
		// read_only statements run as: SQL Server has no read-only
		// transaction, so read_only is that user's privileges, held by the
		// server.
		//
		// Or (Phase 60) an ephemeral_role: an administrative login that
		// mints, per call, a login in the template role and drops it.
		switch {
		case in.Kind != store.CredPassword && in.Kind != store.CredEphemeralRole:
			writeError(w, http.StatusBadRequest, "an mssql target takes a password or ephemeral_role credential")
			return
		case !mssqlexec.ValidLogin(in.Username):
			// A backslash would make the driver try Windows (NTLM)
			// authentication instead of SQL authentication.
			writeError(w, http.StatusBadRequest, "username (a SQL login: 1–128 characters, no backslash or control character) is required")
			return
		case in.Kind == store.CredEphemeralRole && !mssqlexec.ValidTemplate(in.Template):
			writeError(w, http.StatusBadRequest, "template (the database role each call's login joins: a plain identifier, not dbo, guest, sys, db_owner, db_securityadmin, db_accessadmin or db_ddladmin) is required for an ephemeral_role credential")
			return
		case in.Kind == store.CredEphemeralRole && strings.EqualFold(in.Template, in.Username):
			writeError(w, http.StatusBadRequest, "template must differ from the administrative login")
			return
		case in.Kind == store.CredEphemeralRole:
		case !mssqlexec.ValidReadAs(in.Template):
			writeError(w, http.StatusBadRequest, "template (the read-only database user read_only statements run as: a plain identifier, not dbo, guest or sys) is required for an mssql credential")
			return
		case strings.EqualFold(in.Template, in.Username):
			writeError(w, http.StatusBadRequest, "template must differ from the login: read_only runs with the read-only user's privileges, not the login's")
			return
		}
	case store.TargetKindWinRM:
		// A local account's password (Phase 41): Basic authentication, which
		// WinRM accepts for local accounts only.
		switch {
		case in.Kind != store.CredPassword:
			writeError(w, http.StatusBadRequest, "a winrm target takes a password credential")
			return
		case in.Username == "" || len(in.Username) > 104 || strings.Contains(in.Username, ":") || strings.ContainsFunc(in.Username, unicode.IsControl):
			// A colon would split Basic authentication's user:password.
			writeError(w, http.StatusBadRequest, "username (a local Windows account, no colon or control character) is required")
			return
		}
	case store.TargetKindK8s:
		// A service-account token, named by its service account: a target
		// may hold several (a reader, a restarter) and the agent picks one
		// with the tools' username argument, as ssh_exec picks an account.
		//
		// Or (Phase 60) a k8s_token_request: the token of a minting service
		// account, and the service account (namespace/name) each call's
		// token is minted for.
		switch {
		case in.Kind != store.CredBearer && in.Kind != store.CredK8sTokenRequest:
			writeError(w, http.StatusBadRequest, "a k8s target takes a bearer credential (a service-account token) or a k8s_token_request credential (a minting service account's token)")
			return
		case !k8s.ValidServiceAccount(in.Username):
			writeError(w, http.StatusBadRequest, "username (the service account the token belongs to, a DNS subdomain) is required")
			return
		case in.Kind == store.CredK8sTokenRequest && !validServiceAccountRef(in.Template):
			writeError(w, http.StatusBadRequest, "template (namespace/name: the service account each call's token is minted for) is required for a k8s_token_request credential")
			return
		}
	case store.TargetKindMCP, store.TargetKindHTTP:
		switch {
		case in.Kind != store.CredBearer && in.Kind != store.CredHeader && in.Kind != store.CredOAuthClient:
			writeError(w, http.StatusBadRequest, "an "+t.Kind+" target takes a bearer, header or oauth_client credential")
			return
		case in.Kind == store.CredHeader && !headerNameRE.MatchString(in.HeaderName):
			writeError(w, http.StatusBadRequest, "header_name is required for a header credential")
			return
		case in.Kind == store.CredHeader && strings.EqualFold(in.HeaderName, "Authorization"):
			writeError(w, http.StatusBadRequest, "use kind bearer for the Authorization header")
			return
		case in.Kind == store.CredOAuthClient && (in.ClientID == "" || len(in.ClientID) > 256):
			writeError(w, http.StatusBadRequest, "client_id (1–256 characters) is required for an oauth_client credential")
			return
		case in.Kind == store.CredOAuthClient && len(in.Scope) > 512:
			writeError(w, http.StatusBadRequest, "scope is too long (512 characters at most)")
			return
		}
		if in.Kind == store.CredOAuthClient {
			// The client secret will be presented to this endpoint: it gets the
			// same scheme rule as the upstream URL itself (Phase 27).
			if err := oauthcc.ValidateTokenURL(in.TokenURL, s.opts.Upstream.AllowHTTP); err != nil {
				writeError(w, http.StatusBadRequest, "token_url: "+err.Error())
				return
			}
		}
		if keyed {
			// The assertion is addressed to the authorization server by its
			// issuer identifier, which the operator states: PAMvMCP does not
			// guess it from the token endpoint. And it is signed with the
			// client key in custody (Phase 56), which must exist to be
			// registered there: made now if this is its first use.
			in.Issuer = strings.TrimSpace(in.Issuer)
			if len(in.Issuer) > 512 || oauthcc.ValidateTokenURL(in.Issuer, s.opts.Upstream.AllowHTTP) != nil {
				writeError(w, http.StatusBadRequest, "issuer (the authorization server's issuer identifier, an https URL of at most 512 characters, which each assertion is addressed to) is required for auth private_key_jwt")
				return
			}
			if _, err := s.clientKeys(r.Context()); err != nil {
				writeError(w, http.StatusServiceUnavailable, "the client key could not be opened; the credential was not created")
				return
			}
		}
		// One injected credential per upstream: a second would silently win or lose.
		existing, _ := s.store.ListCredentials(r.Context(), t.ID)
		if len(existing) > 0 {
			writeError(w, http.StatusConflict, "an "+t.Kind+" target holds one credential; delete the existing one first")
			return
		}
	}
	// The AAD binds the row id, so the id is reserved first, the secret sealed
	// under it, and the row inserted already sealed in one write: a crash can
	// leave an unused id, never a credential with an empty secret.
	id, err := s.store.ReserveCredentialID(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	enc, err := s.vault.Encrypt(r.Context(), in.Secret, store.CredentialAAD(t.ID, id))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "vault error")
		return
	}
	c := store.Credential{ID: id, TargetID: t.ID, Username: in.Username, Kind: in.Kind, HeaderName: in.HeaderName, TokenURL: in.TokenURL, ClientID: in.ClientID, Scope: in.Scope, PublicKey: publicKey, Template: in.Template, SecretEnc: enc}
	if keyed {
		c.ClientAuth, c.AuthIssuer = oauthcc.AuthPrivateKeyJWT, in.Issuer
	}
	if err := s.store.CreateCredential(r.Context(), &c); err != nil {
		writeError(w, storeStatus(err), "cannot create credential")
		return
	}
	p := principalFrom(r.Context())
	detail := fmt.Sprintf("target:%s cred:%d user:%s kind:%s", t.Name, c.ID, c.Username, c.Kind)
	if c.Kind == store.CredOAuthClient {
		detail += fmt.Sprintf(" token_url:%s client_id:%s", broker.Field(c.TokenURL, 160), broker.Field(c.ClientID, 64))
	}
	if c.ClientAuth != "" {
		detail += fmt.Sprintf(" auth:%s issuer:%s", c.ClientAuth, broker.Field(c.AuthIssuer, 160))
	}
	if c.Kind == store.CredSSHCA {
		detail += " ca:" + caFingerprint
	}
	if c.Kind == store.CredEphemeralRole {
		detail += " template:" + c.Template
	}
	if t.Kind == store.TargetKindMSSQL && c.Kind == store.CredPassword {
		detail += " read_as:" + c.Template
	}
	if c.Kind == store.CredK8sTokenRequest {
		detail += " service_account:" + c.Template
	}
	// A credential nobody can account for must not exist: audit or roll back.
	if err := s.mustAudit(r.Context(), p.Name, "credential.create", detail); err != nil {
		_ = s.store.DeleteCredential(r.Context(), c.ID)
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; credential not created")
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := s.store.GetCredential(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "credential not found")
		return
	}
	if err := s.removeCredential(r.Context(), principalFrom(r.Context()).Name, c, ""); err != nil {
		writeError(w, storeStatus(err), "cannot delete credential")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// removeCredential deletes a credential on behalf of actor: an
// administrator's deletion, or a human's own login (Phase 53, via " via:me").
func (s *Server) removeCredential(ctx context.Context, actor string, c *store.Credential, via string) error {
	// An OAuth login ends at its authorization server before it ends here
	// (Phase 48): afterwards there is no refresh token left to revoke with.
	// The deletion does not wait on the answer: a revocation that stands only
	// when the server is reachable is not one.
	revoked := s.revokeLogin(ctx, c)
	dctx, kept := s.keepDeleted(ctx, actor)
	if err := s.store.DeleteCredential(dctx, c.ID); err != nil {
		return err
	}
	// A token minted from a deleted registration must not outlive it here
	// (Phase 27); the upstream's own expiry bounds it there.
	s.minter.Forget(mintKey(c.ID))
	detail := fmt.Sprintf("cred:%d target_id:%d user:%s", c.ID, c.TargetID, c.Username)
	if c.Kind == store.CredOAuthLogin {
		detail += fmt.Sprintf(" kind:%s%s revoked_at_server:%s", c.Kind, loginFor(c.ForUserIssuer, c.ForUser), revoked)
	}
	s.audit(ctx, actor, "credential.delete", detail+via+keptDetail(kept))
	return nil
}

// keepDeleted is ctx for an administrator's deletion, which the server's store
// keeps when the deployment keeps them (PAMv2's Phase 37), and the Keep that
// says afterwards what was. It is restored on the server's own console.
func (s *Server) keepDeleted(ctx context.Context, actor string) (context.Context, *serverstore.Keep) {
	k := &serverstore.Keep{By: actor, Until: time.Now().UTC().AddDate(0, 0, s.opts.DeletedKeepDays)}
	if s.opts.DeletedKeepDays <= 0 {
		return ctx, k
	}
	return serverstore.KeepDeleted(ctx, k), k
}

// keptDetail is what a deletion's row adds when something was kept.
func keptDetail(k *serverstore.Keep) string {
	if k.Item == nil {
		return ""
	}
	return fmt.Sprintf(" deleted:%d keep_until:%s", k.Item.ID, k.Item.KeepUntil.Format(time.RFC3339))
}

// --- grants ---

func (s *Server) listGrants(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.store.GetTarget(r.Context(), id); err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	gs, err := s.store.ListGrants(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, gs)
}

func (s *Server) createGrant(w http.ResponseWriter, r *http.Request) {
	targetID, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		Agent string `json:"agent"`
		// ExpiresInMinutes makes the grant time-bound (Phase 23); 0 or absent
		// is a standing grant, as before.
		ExpiresInMinutes int    `json:"expires_in_minutes"`
		Justification    string `json:"justification"`
		// Namespaces: a grant on a k8s target names the only namespaces the
		// k8s_* tools may reach through it (Phase 40); required there, refused
		// on every other kind.
		Namespaces []string `json:"namespaces"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.ExpiresInMinutes < 0 || in.ExpiresInMinutes > maxRESTGrantMinutes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("expires_in_minutes must be 0 (standing) to %d", maxRESTGrantMinutes))
		return
	}
	if utf8.RuneCountInString(in.Justification) > maxJustificationRunes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("justification must be at most %d characters", maxJustificationRunes))
		return
	}
	t, err := s.store.GetTarget(r.Context(), targetID)
	if err != nil {
		writeError(w, storeStatus(err), "target not found")
		return
	}
	namespaces, err := grantNamespaces(t, in.Namespaces)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The agent must exist: a grant to a name nobody holds is a standing
	// permission waiting for whoever registers the name later.
	if _, err := s.store.GetAgentKeyByName(r.Context(), in.Agent); err != nil {
		writeError(w, http.StatusBadRequest, "unknown agent")
		return
	}
	p := principalFrom(r.Context())
	g := store.TargetGrant{TargetID: t.ID, Agent: in.Agent, GrantedBy: p.Name, Justification: in.Justification, Namespaces: namespaces}
	expires := "standing"
	if in.ExpiresInMinutes > 0 {
		exp := time.Now().UTC().Add(time.Duration(in.ExpiresInMinutes) * time.Minute)
		g.ExpiresAt = &exp
		expires = exp.Format(time.RFC3339)
	}
	if err := s.store.CreateGrant(r.Context(), &g); err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot create grant"))
		return
	}
	detail := fmt.Sprintf("target:%s agent:%s id:%d expires_at:%s justification:%s", t.Name, g.Agent, g.ID, expires, broker.Field(in.Justification, 160))
	if len(g.Namespaces) > 0 {
		detail += " namespaces:" + strings.Join(g.Namespaces, ",")
	}
	s.audit(r.Context(), p.Name, "grant.create", detail)
	writeJSON(w, http.StatusCreated, g)
}

// maxGrantNamespaces bounds the namespaces one grant names.
const maxGrantNamespaces = 32

// grantNamespaces checks the namespaces a grant on t names (Phase 40): one to
// maxGrantNamespaces valid namespace names on a k8s target, deduplicated and
// sorted; none on any other kind. There is no wildcard: a grant covering every
// namespace is a cluster-wide grant, and that is the token's RBAC to give.
func grantNamespaces(t *store.Target, in []string) ([]string, error) {
	if t.Kind != store.TargetKindK8s {
		if len(in) > 0 {
			return nil, errors.New("namespaces apply to a grant on a k8s target only")
		}
		return nil, nil
	}
	var out []string
	for _, ns := range in {
		ns = strings.TrimSpace(ns)
		if !k8s.ValidNamespace(ns) {
			return nil, fmt.Errorf("namespace %s is not a namespace name", broker.Field(ns, 64))
		}
		if !slices.Contains(out, ns) {
			out = append(out, ns)
		}
	}
	if len(out) == 0 || len(out) > maxGrantNamespaces {
		return nil, fmt.Errorf("a grant on a k8s target names 1 to %d namespaces", maxGrantNamespaces)
	}
	slices.Sort(out)
	return out, nil
}

// caOf names a k8s or winrm target's trust anchor for the trail: the SHA-256
// of the PEM bundle as stored, or the system roots.
func caOf(ca string) string {
	if ca == "" {
		return "system-roots"
	}
	sum := sha256.Sum256([]byte(ca))
	return "sha256:" + hex.EncodeToString(sum[:8])
}

func (s *Server) deleteGrant(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	grants, _ := s.store.ListGrants(r.Context(), 0)
	detail := fmt.Sprintf("id:%d", id)
	for _, g := range grants {
		if g.ID == id {
			if t, err := s.store.GetTarget(r.Context(), g.TargetID); err == nil {
				detail = fmt.Sprintf("target:%s agent:%s id:%d", t.Name, g.Agent, id)
			}
		}
	}
	if err := s.store.DeleteGrant(r.Context(), id); err != nil {
		writeError(w, storeStatus(err), "grant not found")
		return
	}
	p := principalFrom(r.Context())
	s.audit(r.Context(), p.Name, "grant.delete", detail)
	w.WriteHeader(http.StatusNoContent)
}

// --- agents ---

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	ks, err := s.store.ListAgentKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, ks)
}

// agentRequest is a new agent as POST /api/agents takes it.
type agentRequest struct {
	Name          string `json:"name"`
	Owner         string `json:"owner"`
	ExpiresInDays int    `json:"expires_in_days"`
	agentContext
	// Identity binds the agent to a workload identity instead of a key
	// (Phase 26): a token from Issuer whose subject is Subject. For an issuer
	// declared `delegation: user` (Phase 47) the tokens are a human's, and the
	// agent is the Client they are issued to instead; where those tokens name
	// their actor at another issuer (`act.iss`, Phase 62), ActorIssuer is
	// that issuer, and the agent is bound by the three together.
	Identity *agentBinding `json:"identity"`
	// DPoP makes the agent's credential more than a bearer (Phase 65): each
	// request must prove possession of a key.
	DPoP *agentDPoP `json:"dpop"`
}

type agentBinding struct {
	Issuer      string `json:"issuer"`
	Subject     string `json:"subject"`
	Client      string `json:"client"`
	ActorIssuer string `json:"actor_issuer"`
}

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request) {
	var in agentRequest
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k, token, code, msg := s.addAgent(r.Context(), principalFrom(r.Context()), in, "")
	if code != 0 {
		writeError(w, code, msg)
		return
	}
	if k.Bound() {
		writeJSON(w, http.StatusCreated, map[string]any{"agent": k})
		return
	}
	// The plaintext key is returned exactly once; only its hash is stored.
	writeJSON(w, http.StatusCreated, map[string]any{"agent": k, "key": token})
}

// addAgent validates and creates an agent and writes agent.create: the one
// path every route that registers an agent takes (POST /api/agents, and the
// Kubernetes discovery's register, Phase 37, which appends its provenance to
// the row through extra). On failure it returns the HTTP status and message;
// a key agent's plaintext key is returned once, a bound agent has none.
func (s *Server) addAgent(ctx context.Context, p *auth.Principal, in agentRequest, extra string) (*store.AgentKey, string, int, string) {
	in.Name = strings.TrimSpace(in.Name)
	if !nameRE.MatchString(in.Name) {
		return nil, "", http.StatusBadRequest, "name must match ^[a-z0-9][a-z0-9-]{0,62}$"
	}
	// The actor of a row names one thing (gap G80). A row is (actor, action,
	// detail), and nothing in it says whether `alice` is the approver or an
	// agent somebody called alice, nor whether `system` is PAMvMCP or an
	// agent. A username was refused the reserved names since G12; an agent's
	// name was held to its shape and nothing else. So an agent takes neither
	// a name that already means something nor a human's, and createUser
	// refuses an agent's name, the other way round.
	if store.ReservedName(in.Name) {
		return nil, "", http.StatusBadRequest, "name is reserved"
	}
	switch _, err := s.store.GetUserByName(ctx, in.Name); {
	case err == nil:
		return nil, "", http.StatusBadRequest, "name is a user's: an agent and a person cannot share a name"
	case !errors.Is(err, store.ErrNotFound):
		return nil, "", storeStatus(err), "store error"
	}
	if err := in.agentContext.validate(); err != nil {
		return nil, "", http.StatusBadRequest, err.Error()
	}
	// The owner is the human held accountable and the one person who may NOT
	// approve this agent's calls. It must be a real user: free text would let a
	// typo silently orphan the agent and void four-eyes.
	if in.Owner == "" {
		return nil, "", http.StatusBadRequest, "owner (an existing user) is required"
	}
	// People are named canonically (PAMv2's Phase 9): so is an owner looked up.
	owner, err := s.store.GetUserByName(ctx, auth.CanonicalName(in.Owner))
	if err != nil {
		return nil, "", http.StatusBadRequest, "owner must be an existing user"
	}
	// Bounded (G28): beyond ten years the duration arithmetic overflows into a
	// garbage expiry, and no agent key should live that long anyway.
	if in.ExpiresInDays < 0 || in.ExpiresInDays > maxAgentKeyDays {
		return nil, "", http.StatusBadRequest, fmt.Sprintf("expires_in_days must be 0 (never) to %d", maxAgentKeyDays)
	}
	// The deployment's ceiling on a key's life (PAMv2's Phase 11). A bound
	// agent holds no key, and its tokens' life is its issuer's.
	if ceiling := s.opts.AgentKeyMaxDays; ceiling > 0 && in.Identity == nil && (in.ExpiresInDays == 0 || in.ExpiresInDays > ceiling) {
		return nil, "", http.StatusBadRequest, fmt.Sprintf("expires_in_days must be 1 to %d: this deployment's agent keys live at most %d days (PAM_AGENT_KEY_MAX_DAYS)", ceiling, ceiling)
	}
	// The owner is stored as the user's canonical username (gap G34): policy
	// compares caller.on_behalf_of and not_agents exactly, while four-eyes and
	// offboarding compare case-insensitively, and both must name the same person.
	k := store.AgentKey{Name: in.Name, Owner: owner.Username, Purpose: in.Purpose, Kind: in.Kind, Environment: in.Environment}
	var token string
	if in.Identity != nil {
		// A bound agent (Phase 26) holds no key: a token minted by the issuer
		// for this subject authenticates it. The issuer must be one PAMvMCP is
		// configured to trust, or the binding could never authenticate and
		// would only reserve a name.
		iss, sub, client := strings.TrimSpace(in.Identity.Issuer), strings.TrimSpace(in.Identity.Subject), strings.TrimSpace(in.Identity.Client)
		actorIss := strings.TrimSpace(in.Identity.ActorIssuer)
		if iss == "" || len(iss) > maxBindingLen || len(sub) > maxBindingLen || len(client) > maxBindingLen {
			return nil, "", http.StatusBadRequest, fmt.Sprintf("identity needs an issuer; issuer, subject and client are each at most %d characters", maxBindingLen)
		}
		if s.opts.Issuers == nil || !s.opts.Issuers().Known(iss) {
			return nil, "", http.StatusBadRequest, "identity.issuer is not a configured issuer (PAM_AGENT_ISSUERS_FILE)"
		}
		// What the agent is bound by depends on whose tokens the issuer mints
		// (Phase 47), and naming the wrong one is refused rather than stored:
		// a subject under a `delegation: user` issuer would be a human's, and a
		// client under any other issuer is a claim nothing compares.
		switch userTokens := s.opts.Issuers().UserDelegation(iss); {
		case userTokens && (client == "" || sub != ""):
			return nil, "", http.StatusBadRequest, "this issuer is declared `delegation: user`: its tokens name a human in `sub`, so bind the agent with identity.client (the client its tokens are issued to), not identity.subject"
		case !userTokens && (sub == "" || client != ""):
			return nil, "", http.StatusBadRequest, "identity needs a subject (identity.client applies only to an issuer declared `delegation: user`)"
		case userTokens:
			sub = client // one column holds what the binding is compared with
		}
		// The actor's issuer (Phase 62) is where the client is named when the
		// tokens say it is not their own issuer (`act.iss`). It applies to an
		// actor only, so to a `delegation: user` issuer only; it need not be
		// an issuer PAMvMCP is configured with, since no token of its own is
		// ever read: the token's issuer vouches for the claim. Naming the
		// token's issuer itself is refused rather than stored: the verifier
		// reads that as no actor issuer, and the binding would never match.
		switch {
		case actorIss == "":
		case !s.opts.Issuers().UserDelegation(iss):
			return nil, "", http.StatusBadRequest, "identity.actor_issuer applies only to an issuer declared `delegation: user`, whose tokens name the agent as an actor"
		case actorIss == iss:
			return nil, "", http.StatusBadRequest, "identity.actor_issuer is the issuer the actor is named at when that is not the token's own; leave it out for an actor of the same issuer"
		case !jwtid.ValidActorIssuer(actorIss):
			return nil, "", http.StatusBadRequest, fmt.Sprintf("identity.actor_issuer is at most %d characters and holds no control character", maxBindingLen)
		}
		// A SPIFFE trust domain's tokens name SPIFFE IDs of that domain and
		// nothing else (Phase 62): a subject that is not one could never
		// authenticate, and would only reserve a name.
		if td, ok := s.opts.Issuers().SPIFFE(iss); ok && !jwtid.SPIFFEID(sub, td) {
			return nil, "", http.StatusBadRequest, fmt.Sprintf("this issuer is the SPIFFE trust domain %s: identity.subject must be a SPIFFE ID in it (spiffe://%s/<path>)", td, td)
		}
		k.Issuer, k.Subject, k.ActorIssuer = iss, sub, actorIss
	} else {
		var err error
		if token, err = newAgentKey(); err != nil {
			return nil, "", http.StatusInternalServerError, "rng error"
		}
		k.TokenHash = auth.TokenHash(token)
	}
	if in.ExpiresInDays > 0 {
		exp := time.Now().UTC().Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour)
		k.ExpiresAt = &exp
	}
	// Bound to a proof key from the first request (Phase 65).
	required, jkt, problem := in.DPoP.resolve(k.Issuer != "")
	if problem != "" {
		return nil, "", http.StatusBadRequest, problem
	}
	k.DPoPRequired, k.DPoPJKT = required, jkt
	if err := s.store.CreateAgentKey(ctx, &k); err != nil {
		return nil, "", storeStatus(err), s.storeErrorMessage(err, "cannot create agent")
	}
	identity := "identity:key"
	if k.Bound() {
		// The row says which claim the binding is compared with.
		claim := " subject:"
		if s.opts.Issuers != nil && s.opts.Issuers().UserDelegation(k.Issuer) {
			claim = " client:"
		}
		identity = "identity:jwt issuer:" + broker.Field(k.Issuer, 128) + claim + broker.Field(k.Subject, 128)
		if k.ActorIssuer != "" {
			identity += " actor_issuer:" + broker.Field(k.ActorIssuer, 128)
		}
	}
	if k.DPoPRequired {
		identity += " " + dpopDetail(true, k.DPoPJKT)
	}
	if err := s.mustAudit(ctx, p.Name, store.ActionAgentCreate, fmt.Sprintf("agent:%s owner:%s id:%d kind:%s environment:%s %s%s", k.Name, k.Owner, k.ID, orDash(k.Kind), orDash(k.Environment), identity, extra)); err != nil {
		_ = s.store.DeleteAgentKey(ctx, k.ID)
		return nil, "", http.StatusServiceUnavailable, "audit unavailable; agent not created"
	}
	return &k, token, 0, ""
}

// maxBindingLen bounds an issuer URL or a subject (a SPIFFE ID or a
// Kubernetes service-account name are far shorter).
const maxBindingLen = 512

func (s *Server) setAgentDisabled(disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := pathID(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		k, err := s.store.GetAgentKey(r.Context(), id)
		if err != nil {
			writeError(w, storeStatus(err), "agent not found")
			return
		}
		if k.RetiredAt != nil {
			// Retirement is terminal (Phase 19): neither stop nor start applies.
			writeError(w, http.StatusConflict, "agent is retired")
			return
		}
		if err := s.store.SetAgentKeyDisabled(r.Context(), id, disabled); err != nil {
			writeError(w, storeStatus(err), "store error")
			return
		}
		action := "agent.enable"
		if disabled {
			action = "agent.disable"
		} else if err := s.store.PutSetting(r.Context(), riskFloorKey(k.Name), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			// Enabled regardless; without the floor the old signals still count
			// and a threshold may suspend the agent again (gap G47).
			s.log.Error("risk floor not recorded on enable", "agent", k.Name, "err", err)
		}
		p := principalFrom(r.Context())
		s.audit(r.Context(), p.Name, action, fmt.Sprintf("agent:%s id:%d", k.Name, id))
		k.Disabled = disabled
		writeJSON(w, http.StatusOK, k)
	}
}

// rotateAgent replaces an agent key's secret (gap G31): the new key is returned
// once, the old one stops authenticating at once, and grants, owner, expiry and
// disabled state are untouched — rotating is not re-provisioning.
func (s *Server) rotateAgent(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k, err := s.store.GetAgentKey(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	if k.Bound() {
		writeError(w, http.StatusConflict, "bound identity has no key to rotate; rotate the issuer's signing key instead")
		return
	}
	token, err := newAgentKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	// Under a ceiling on a key's life (PAMv2's Phase 11), a key issued before
	// it keeps its own expiry until it is rotated; the rotated key lives no
	// longer than the ceiling allows. The expiry is set before the new key
	// exists, so no new key ever outlives the ceiling.
	if ceiling := s.opts.AgentKeyMaxDays; ceiling > 0 {
		limit := time.Now().UTC().Add(time.Duration(ceiling) * 24 * time.Hour)
		if k.ExpiresAt == nil || k.ExpiresAt.After(limit) {
			if err := s.store.SetAgentKeyExpiry(r.Context(), id, &limit); err != nil {
				writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot rotate agent key"))
				return
			}
			k.ExpiresAt = &limit
		}
	}
	if err := s.store.SetAgentKeyToken(r.Context(), id, auth.TokenHash(token)); err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot rotate agent key"))
		return
	}
	p := principalFrom(r.Context())
	detail := fmt.Sprintf("agent:%s id:%d", k.Name, id)
	if k.ExpiresAt != nil {
		detail += " expires:" + k.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if err := s.mustAudit(r.Context(), p.Name, store.ActionAgentRotate, detail); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the key was rotated but not recorded — rotate again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": k, "key": token})
}

func (s *Server) deleteAgent(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k, err := s.store.GetAgentKey(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	if err := s.store.DeleteAgentKey(r.Context(), id); err != nil {
		writeError(w, storeStatus(err), "store error")
		return
	}
	p := principalFrom(r.Context())
	s.audit(r.Context(), p.Name, "agent.delete", fmt.Sprintf("agent:%s id:%d", k.Name, id))
	w.WriteHeader(http.StatusNoContent)
}

// --- users ---

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.usersWithSubjects(r) // each with the subjects they are bound to (Phase 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, us)
}

// mayGrant is the server's rule that no one grants or manages more than they
// hold (PAMv2's Phase 4: people are the server's, and a custom profile may
// carry manage_users without being an administrator). An administrator may
// do anything; anyone else may create, rotate or delete only a person whose
// role or profile grants nothing they lack, and give only groups they are in,
// since a group is what a rule's `approvers:` admits. A refusal is 403 and
// audited.
func (s *Server) mayGrant(w http.ResponseWriter, r *http.Request, p *auth.Principal, roleOrProfile string, groups []string, verb string) bool {
	if p.IsAdmin() {
		return true
	}
	if caps, err := s.resolver.CapsOf(r.Context(), roleOrProfile); err != nil || !p.Covers(caps) {
		s.audit(r.Context(), p.Name, "auth.denied", fmt.Sprintf("reason:beyond-caps verb:%s role:%s", strings.ReplaceAll(verb, " ", "-"), roleOrProfile))
		writeError(w, http.StatusForbidden, "cannot "+verb+" an identity whose capabilities you do not hold")
		return false
	}
	for _, g := range groups {
		if !slices.Contains(p.Groups, g) {
			s.audit(r.Context(), p.Name, "auth.denied", "reason:group-not-held group:"+g)
			writeError(w, http.StatusForbidden, "cannot give a group you are not in: "+g)
			return false
		}
	}
	return true
}

// tokenExpiry is when a token issued now stops working: the server's
// PAM_USER_TOKEN_TTL_HOURS, read by this program too (PAMv2's Phase 4), or
// never when it is unset.
func (s *Server) tokenExpiry() *time.Time {
	if s.opts.UserTokenTTL <= 0 {
		return nil
	}
	t := time.Now().Add(s.opts.UserTokenTTL).UTC()
	return &t
}

// endSessions ends a person's sign-in sessions, as the server does when it
// rotates their token or deletes them, and says so for the audit row. Their
// live sessions through the server's proxies are the server's to cut.
func (s *Server) endSessions(ctx context.Context, username string) string {
	n, err := s.store.EndSessions(ctx, username)
	if err != nil {
		s.log.Error("ending sign-in sessions failed", "user", username, "err", err)
		return " sessions_end_failed"
	}
	if n > 0 {
		return fmt.Sprintf(" sessions_ended:%d", n)
	}
	return ""
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string   `json:"username"`
		Role     string   `json:"role"`
		Groups   []string `json:"groups"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Username = strings.ToLower(strings.TrimSpace(in.Username))
	if !usernameRE.MatchString(in.Username) {
		writeError(w, http.StatusBadRequest, "username must match ^[a-z0-9][a-z0-9._-]{0,62}$")
		return
	}
	role, err := store.ParseHumanRole(in.Role)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Names that already mean something are not usernames (gap G12): the
	// bootstrap principal, the roles a policy's `approvers:` may name, the
	// non-human role and the sweeper's actor.
	if store.ReservedName(in.Username) {
		writeError(w, http.StatusBadRequest, "username is reserved")
		return
	}
	// Nor an agent's (gap G80): an agent's rows and a person's carry the same
	// actor column. A retired agent's name stays taken, because its rows stay.
	switch _, err := s.store.GetAgentKeyByName(r.Context(), in.Username); {
	case err == nil:
		writeError(w, http.StatusBadRequest, "username is an agent's: a person and an agent cannot share a name")
		return
	case !errors.Is(err, store.ErrNotFound):
		writeError(w, storeStatus(err), "store error")
		return
	}
	for _, g := range in.Groups {
		if !nameRE.MatchString(g) {
			writeError(w, http.StatusBadRequest, "group names must match ^[a-z0-9][a-z0-9-]{0,62}$")
			return
		}
		// A group gives no role (PAMv2's Phase 23): a rule's `approvers:`
		// admits roles and groups in one list.
		if roleNamed(g) {
			writeError(w, http.StatusBadRequest, "a group gives no role: "+g+" is a role's name")
			return
		}
	}
	p := principalFrom(r.Context())
	if !s.mayGrant(w, r, p, string(role), in.Groups, "create") {
		return
	}
	token, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	u := store.User{Username: auth.CanonicalName(in.Username), Role: string(role), Groups: in.Groups, TokenHash: auth.TokenHash(token), TokenExpiresAt: s.tokenExpiry()}
	if err := s.store.CreateUser(r.Context(), &u); err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot create user"))
		return
	}
	s.audit(r.Context(), p.Name, "user.create", fmt.Sprintf("user:%s role:%s groups:%s", u.Username, u.Role, strings.Join(u.Groups, ",")))
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "token": token})
}

// rotateUser replaces a human's token (gap G31): returned once, old one dead.
func (s *Server) rotateUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	var u *store.User
	for i := range users {
		if users[i].ID == id {
			u = &users[i]
		}
	}
	if u == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	p := principalFrom(r.Context())
	if !s.mayGrant(w, r, p, u.Role, nil, "rotate the token of") {
		return
	}
	token, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	exp := s.tokenExpiry()
	if err := s.store.SetUserToken(r.Context(), id, auth.TokenHash(token), exp); err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot rotate token"))
		return
	}
	u.TokenExpiresAt = exp
	s.audit(r.Context(), p.Name, "user.rotate", fmt.Sprintf("user:%s role:%s id:%d", u.Username, u.Role, id)+s.endSessions(r.Context(), u.Username))
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "token": token})
}

// deleteUser removes a human and SUSPENDS every agent they owned (gap G11): the
// accountable person is gone, so the agents must stop, but the rows stay for the
// record. Each suspension is audited with its reason.
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	var u *store.User
	for i := range users {
		if users[i].ID == id {
			u = &users[i]
		}
	}
	if u == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if !s.mayGrant(w, r, principalFrom(r.Context()), u.Role, nil, "delete") {
		return
	}
	// The subjects this human was bound to go with them (Phase 50); the row
	// of the deletion says how many, so the end of a binding is on record
	// whichever way it ended.
	bound := 0
	if subjects, err := s.store.ListUserSubjects(r.Context()); err == nil {
		for _, b := range subjects {
			if b.UserID == id {
				bound++
			}
		}
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		writeError(w, storeStatus(err), "user not found")
		return
	}
	p := principalFrom(r.Context())
	detail := fmt.Sprintf("user:%s role:%s id:%d", u.Username, u.Role, id)
	if bound > 0 {
		detail += fmt.Sprintf(" subjects_unbound:%d", bound)
	}
	s.audit(r.Context(), p.Name, "user.delete", detail+s.endSessions(r.Context(), u.Username))
	keys, err := s.store.ListAgentKeys(r.Context())
	if err != nil {
		s.log.Error("owner offboarding: listing agents failed; agents owned by the deleted user may still be active", "user", u.Username, "err", err)
	}
	suspended := 0
	for _, k := range keys {
		if !strings.EqualFold(k.Owner, u.Username) || k.Disabled {
			continue
		}
		if err := s.store.SetAgentKeyDisabled(r.Context(), k.ID, true); err != nil {
			s.log.Error("owner offboarding: suspending agent failed", "agent", k.Name, "err", err)
			continue
		}
		s.audit(r.Context(), p.Name, "agent.disable", fmt.Sprintf("agent:%s id:%d reason:owner-offboarded owner:%s", k.Name, k.ID, u.Username))
		s.alert(r.Context(), "agent.disable", p.Name, fmt.Sprintf("agent %s suspended: owner %s offboarded", k.Name, u.Username))
		suspended++
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": u.Username, "agents_suspended": suspended})
}

// --- audit ---

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	evs, err := s.store.ListAudit(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, evs)
}

// validServiceAccountRef reports whether s names a service account as
// namespace/name (Phase 60).
func validServiceAccountRef(s string) bool {
	ns, name, ok := strings.Cut(s, "/")
	return ok && k8s.ValidNamespace(ns) && k8s.ValidServiceAccount(name)
}
