package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Phase 60 — no standing credential for Kubernetes. A k8s_token_request
// credential vaults the token of a minting service account whose only right
// is to create tokens for named service accounts; per call, PAMvMCP asks the
// API server's TokenRequest for a token of the service account the call runs
// as, for the shortest life the API allows, and never stores it.

// MinTokenSeconds is the shortest life a TokenRequest may ask for: the API
// server refuses less than ten minutes.
const MinTokenSeconds = 600

// Minted is a token a TokenRequest answered. ID is the token's `jti` when it
// is a JWT that names one: the credential id the cluster's own audit log
// records for requests made with it, so the two records can be joined.
type Minted struct {
	Token     string
	ExpiresAt time.Time
	ID        string
}

// tokenID reads a JWT's jti without verifying it: it is only a label, read
// from a token PAMvMCP just received from the API server over TLS.
func tokenID(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		JTI string `json:"jti"`
	}
	if json.Unmarshal(raw, &claims) != nil || len(claims.JTI) > 128 {
		return ""
	}
	return claims.JTI
}

// RequestToken asks the API server, as the client's own (minting) token, for
// a token of serviceAccount in namespace, valid for seconds (at least
// MinTokenSeconds). The answer's token is never logged or kept here.
func (c *Client) RequestToken(ctx context.Context, namespace, serviceAccount string, seconds int) (Minted, error) {
	if !ValidNamespace(namespace) || !ValidServiceAccount(serviceAccount) {
		return Minted{}, errors.New("k8s: token request: invalid namespace or service account")
	}
	if seconds < MinTokenSeconds {
		seconds = MinTokenSeconds
	}
	body, _ := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec":       map[string]any{"expirationSeconds": seconds},
	})
	path := Path("api", "v1", "namespaces", namespace, "serviceaccounts", serviceAccount, "token")
	r, err := c.Do(ctx, http.MethodPost, path, nil, body, "application/json")
	if err != nil {
		return Minted{}, fmt.Errorf("k8s: token request for %s/%s: %w", namespace, serviceAccount, err)
	}
	if r.Truncated {
		return Minted{}, ErrTooLarge
	}
	var out struct {
		Status struct {
			Token               string    `json:"token"`
			ExpirationTimestamp time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil || out.Status.Token == "" || out.Status.ExpirationTimestamp.IsZero() {
		return Minted{}, fmt.Errorf("k8s: token request for %s/%s: the answer holds no token", namespace, serviceAccount)
	}
	return Minted{Token: out.Status.Token, ExpiresAt: out.Status.ExpirationTimestamp, ID: tokenID(out.Status.Token)}, nil
}
