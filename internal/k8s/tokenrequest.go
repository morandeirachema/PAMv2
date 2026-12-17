package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
	return c.requestToken(ctx, namespace, serviceAccount, seconds, nil)
}

// BoundObject is the object a token is bound to (PAMv2's Phase 31): the API
// server refuses the token once that object is gone, whatever its expiry
// says. A session's token is bound to a Secret made for the session alone
// and deleted when it ends.
type BoundObject struct {
	Kind string // "Secret"
	Name string
	UID  string
}

// RequestBoundToken is RequestToken for a token bound to obj, an object in
// the service account's namespace.
func (c *Client) RequestBoundToken(ctx context.Context, namespace, serviceAccount string, seconds int, obj BoundObject) (Minted, error) {
	if obj.Kind != "Secret" || !ValidName(obj.Name) || obj.UID == "" {
		return Minted{}, errors.New("k8s: token request: a token is bound to a Secret named by its name and uid")
	}
	return c.requestToken(ctx, namespace, serviceAccount, seconds, &obj)
}

func (c *Client) requestToken(ctx context.Context, namespace, serviceAccount string, seconds int, bound *BoundObject) (Minted, error) {
	if !ValidNamespace(namespace) || !ValidServiceAccount(serviceAccount) {
		return Minted{}, errors.New("k8s: token request: invalid namespace or service account")
	}
	if seconds < MinTokenSeconds {
		seconds = MinTokenSeconds
	}
	spec := map[string]any{"expirationSeconds": seconds}
	if bound != nil {
		spec["boundObjectRef"] = map[string]any{"kind": bound.Kind, "apiVersion": "v1", "name": bound.Name, "uid": bound.UID}
	}
	body, _ := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec":       spec,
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

// SessionSecretLabel marks the Secrets PAMv2 makes to bind a session's token
// to (PAMv2's Phase 31), with the session's id as its value; ManagedByLabel
// says who made them.
const (
	SessionSecretLabel = "pamv2.io/session"
	ManagedByLabel     = "app.kubernetes.io/managed-by"
	ManagedByValue     = "pamv2"
)

// CreateBindingSecret makes an empty Opaque Secret in namespace to bind one
// session's token to, labelled with the session and annotated with what it is
// for, and returns its uid. It holds no data: it exists so that deleting it
// ends the token.
func (c *Client) CreateBindingSecret(ctx context.Context, namespace, name, sessionID string, annotations map[string]string) (string, error) {
	if !ValidNamespace(namespace) || !ValidName(name) {
		return "", errors.New("k8s: secret: invalid namespace or name")
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"type":       "Opaque",
		"metadata": map[string]any{
			"name":        name,
			"labels":      map[string]string{ManagedByLabel: ManagedByValue, SessionSecretLabel: sessionID},
			"annotations": annotations,
		},
	})
	if err != nil {
		return "", err
	}
	r, err := c.Do(ctx, http.MethodPost, Path("api", "v1", "namespaces", namespace, "secrets"), url.Values{"fieldManager": {"pamv2"}}, body, "application/json")
	if err != nil {
		return "", fmt.Errorf("k8s: making the session's secret %s/%s: %w", namespace, name, err)
	}
	var out struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if r.Truncated || json.Unmarshal(r.Body, &out) != nil || out.Metadata.UID == "" {
		return "", fmt.Errorf("k8s: making the session's secret %s/%s: the answer names no uid", namespace, name)
	}
	return out.Metadata.UID, nil
}

// DeleteSecret deletes the Secret of that name, if it is still the object of
// that uid (a precondition, so a Secret somebody made again under the name is
// not touched). One already gone is not an error.
func (c *Client) DeleteSecret(ctx context.Context, namespace, name, uid string) error {
	if !ValidNamespace(namespace) || !ValidName(name) {
		return errors.New("k8s: secret: invalid namespace or name")
	}
	body, _ := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "DeleteOptions",
		"preconditions": map[string]string{"uid": uid},
	})
	_, err := c.Do(ctx, http.MethodDelete, Path("api", "v1", "namespaces", namespace, "secrets", name), nil, body, "application/json")
	var st *StatusError
	if errors.As(err, &st) && st.Code == http.StatusNotFound {
		return nil
	}
	return err
}
