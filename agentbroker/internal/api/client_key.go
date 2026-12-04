package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/clientkey"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthcc"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 56 — PAMvMCP as an OAuth client by the rules of MCP 2026-07-28. An
// authorization server that supports Client ID Metadata Documents takes the
// URL of PAMvMCP's document, <PAM_PUBLIC_URL>/oauth/client.json, as its
// client_id, fetches it, and checks each token request's signed assertion
// against the key set the document names, <PAM_PUBLIC_URL>/oauth/jwks.json.
// A login made that way holds no client secret at all.
//
// The signing key is key material under custody, sealed by the vault like the
// chain's keys, so every replica signs with the same one. The keys in force
// are the setting oauth_client_keys, oldest first; the last signs. A rotation
// seals a new key and keeps the one before it published beside it, so a
// server that cached the key set an instant earlier is not left behind.

const (
	// custodyClientKey is the first key's name; a rotation names the next
	// one after its thumbprint.
	custodyClientKey = "oauth_client_key"
	// settingClientKeys lists the key-material names in force, as JSON.
	settingClientKeys = "oauth_client_keys"
	// clientKeyCacheTTL bounds how stale a replica's view of the keys is.
	clientKeyCacheTTL = 5 * time.Second
	// ActionOAuthClientKeyRotated is the primary-trail twin of the store's.
	ActionOAuthClientKeyRotated = store.ActionOAuthClientKeyRotated
)

type clientKeyCache struct {
	mu   sync.Mutex
	at   time.Time
	keys []*clientkey.Key
}

func (s *Server) clientKeyRoutes() {
	// Public: an authorization server fetches both without credentials, as
	// the document's own URL is the client's identity.
	s.mux.HandleFunc("GET "+clientkey.DocumentPath, s.clientDocument)
	s.mux.HandleFunc("GET "+clientkey.JWKSPath, s.clientJWKS)
	// Rotating the key is an administrator's, like rotating the chain signer.
	s.mux.Handle("POST /api/oauth/client-key/rotate", s.authz(auth.CapManageUsers, s.rotateClientKey))
}

// clientDocumentURL is the client_id PAMvMCP's metadata document gives it,
// or "" when it publishes none: with no public address, or one that is not
// https (plain http only where plaintext upstreams were allowed on purpose,
// which a real authorization server would refuse anyway).
func (s *Server) clientDocumentURL() string {
	if s.opts.PublicURL == "" || !s.mcpEnabled() {
		return ""
	}
	u, err := url.Parse(s.opts.PublicURL)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && s.opts.Upstream.AllowHTTP)) {
		return ""
	}
	return clientkey.ClientID(s.opts.PublicURL)
}

func (s *Server) clientDocument(w http.ResponseWriter, _ *http.Request) {
	if s.clientDocumentURL() == "" {
		writeError(w, http.StatusNotFound, "no client metadata document is published: PAM_PUBLIC_URL is not set or not https")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, clientkey.Document(s.opts.PublicURL, s.loginRedirectURI()))
}

func (s *Server) clientJWKS(w http.ResponseWriter, r *http.Request) {
	if s.clientDocumentURL() == "" {
		writeError(w, http.StatusNotFound, "no client metadata document is published")
		return
	}
	keys, err := s.clientKeys(r.Context())
	if err != nil {
		s.log.Error("client keys unreadable", "err", err)
		writeError(w, http.StatusServiceUnavailable, "the client keys cannot be read")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	writeJSON(w, http.StatusOK, clientkey.KeySet(keys))
}

// clientKeys returns the keys in force, oldest first, from a short cache:
// the setting names them and key material holds each one sealed. The first
// key is made on first use, as custody makes the chain's.
func (s *Server) clientKeys(ctx context.Context) ([]*clientkey.Key, error) {
	s.clientKey.mu.Lock()
	defer s.clientKey.mu.Unlock()
	if s.clientKey.keys != nil && time.Since(s.clientKey.at) < clientKeyCacheTTL {
		return s.clientKey.keys, nil
	}
	_, names, err := s.clientKeyNames(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]*clientkey.Key, 0, len(names))
	for _, name := range names {
		k, err := s.custodyKey(ctx, name, name == custodyClientKey)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	s.clientKey.keys, s.clientKey.at = keys, time.Now()
	return keys, nil
}

// clientKeyNames reads the setting: its raw text ("" while unset) and the
// names it lists, the first key's alone while unset.
func (s *Server) clientKeyNames(ctx context.Context) (string, []string, error) {
	raw, err := s.store.GetSetting(ctx, settingClientKeys)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return "", []string{custodyClientKey}, nil
	case err != nil:
		return "", nil, err
	}
	var names []string
	if json.Unmarshal([]byte(raw), &names) != nil || len(names) == 0 {
		return "", nil, errors.New("the setting " + settingClientKeys + " is unreadable")
	}
	return raw, names, nil
}

// custodyKey opens the named key, or, when create is set and it is absent,
// makes it: insert-if-absent, so a replica that loses the race reads the
// winner's.
func (s *Server) custodyKey(ctx context.Context, name string, create bool) (*clientkey.Key, error) {
	for attempt := 0; attempt < 2; attempt++ {
		sealed, err := s.store.GetKeyMaterial(ctx, name)
		switch {
		case err == nil:
			plain, err := s.vault.Decrypt(ctx, sealed, store.KeyMaterialAAD(name))
			if err != nil {
				return nil, fmt.Errorf("client key %s cannot be opened", name)
			}
			return clientkey.Parse(plain)
		case errors.Is(err, store.ErrNotFound) && create:
			text, err := clientkey.Generate()
			if err != nil {
				return nil, err
			}
			sealed, err := s.vault.Encrypt(ctx, text, store.KeyMaterialAAD(name))
			if err != nil {
				return nil, err
			}
			if err := s.store.PutKeyMaterial(ctx, name, sealed); err != nil && !errors.Is(err, store.ErrConflict) {
				return nil, err
			}
			// Read back what is stored, ours or the winner's.
		default:
			return nil, fmt.Errorf("client key %s: %w", name, err)
		}
	}
	return nil, errors.New("client key " + name + " could not be made")
}

// clientAsserter signs PAMvMCP's client assertions with the key in force.
func (s *Server) clientAsserter(ctx context.Context, clientID string) func(audience string) (string, error) {
	return func(audience string) (string, error) {
		keys, err := s.clientKeys(ctx)
		if err != nil {
			return "", err
		}
		return keys[len(keys)-1].Assertion(clientID, audience, time.Now())
	}
}

// rotateClientKey is POST /api/oauth/client-key/rotate: a new key signs from
// now on, and the one it replaces stays published beside it.
func (s *Server) rotateClientKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	raw, names, err := s.clientKeyNames(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "the client keys cannot be read")
		return
	}
	current, err := s.custodyKey(ctx, names[len(names)-1], names[len(names)-1] == custodyClientKey)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "the client key in force cannot be opened")
		return
	}
	text, err := clientkey.Generate()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	next, err := clientkey.Parse(text)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key error")
		return
	}
	name := custodyClientKey + "." + next.ID[:16]
	sealed, err := s.vault.Encrypt(ctx, text, store.KeyMaterialAAD(name))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "vault error")
		return
	}
	if err := s.store.PutKeyMaterial(ctx, name, sealed); err != nil {
		writeError(w, storeStatus(err), "the new key could not be kept")
		return
	}
	updated, _ := json.Marshal([]string{names[len(names)-1], name})
	if err := s.store.SwapSetting(ctx, settingClientKeys, raw, string(updated)); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "the client keys changed while rotating; retry")
			return
		}
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	// A key that signs and nobody can account for must not: audit, or put
	// the keys back as they were.
	if err := s.mustAudit(ctx, p.Name, ActionOAuthClientKeyRotated, fmt.Sprintf("from:%s to:%s", current.ID, next.ID)); err != nil {
		_ = s.store.SwapSetting(ctx, settingClientKeys, string(updated), raw)
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the key was not rotated")
		return
	}
	s.clientKey.mu.Lock()
	s.clientKey.keys = nil
	s.clientKey.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"kid": next.ID, "previous": current.ID, "jwks_uri": strings.TrimRight(s.opts.PublicURL, "/") + clientkey.JWKSPath})
}

// loginClient is how PAMvMCP presents itself at a login's token endpoint:
// by the secret its registration gave it, or, for a client of the metadata
// document, by an assertion signed for that server alone.
func (s *Server) loginClient(ctx context.Context, c *store.Credential, sec loginSecret) oauthcc.Client {
	cl := oauthcc.Client{ID: c.ClientID, Secret: sec.ClientSecret, Method: sec.Auth}
	if cl.Method == oauthcc.AuthPrivateKeyJWT {
		cl.Assert, cl.Issuer = s.clientAsserter(ctx, c.ClientID), c.AuthIssuer
	}
	return cl
}
