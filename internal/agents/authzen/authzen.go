// Package authzen is PAMvMCP as a policy enforcement point of the OpenID
// AuthZEN Authorization API 1.0 (Final): it asks a policy decision point one
// question, may this subject take this action on this resource, and reads a
// boolean back (Phase 68).
//
// The package asks and reads strictly. What is asked about a tool call, and
// what a refusal or a silence does to it, are the broker's. An answer that
// is not exactly a decision is an error, and the caller treats every error
// as no permission.
package authzen

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPath is where a decision point answers an evaluation when it
	// publishes no metadata that says otherwise (§10.1).
	DefaultPath = "/access/v1/evaluation"
	// WellKnown is the metadata document's well-known URI string (§9.2).
	WellKnown = "/.well-known/authzen-configuration"
	// HeaderRequestID identifies a request; the decision point echoes it
	// (§10.1.3).
	HeaderRequestID = "X-Request-ID"
	// DefaultTimeout bounds one evaluation when the operator names none.
	DefaultTimeout = 2 * time.Second
	// maxAnswer bounds an answer and a metadata document; metadataTTL is how
	// long a metadata document, or its absence, is believed.
	maxAnswer   = 64 << 10
	metadataTTL = time.Hour
	// maxReason bounds what is kept of a decision point's reason.
	maxReason = 512
)

// Entity is a subject or a resource (§5.1, §5.2).
type Entity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Action is what the subject would do (§5.3).
type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Request is one access evaluation (§6.1).
type Request struct {
	Subject  Entity         `json:"subject"`
	Action   Action         `json:"action"`
	Resource Entity         `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

// Decision is a decision point's answer. RequestID is the identifier the
// request carried; Reason is its `context.reason_admin`, when it gave one,
// as compact JSON or text, bounded: for the record, never for the requester.
type Decision struct {
	Permit    bool
	RequestID string
	Reason    string
}

// Config names a decision point. URL is its identifier (https, or http on a
// loopback host; no query, no fragment). TokenFile holds a bearer, read for
// every request so a rotated token applies at once; CAFile verifies the
// decision point's certificate instead of the system roots.
type Config struct {
	URL       string
	TokenFile string
	CAFile    string
	Timeout   time.Duration
	// Clock is the client's clock; nil is the wall's.
	Clock func() time.Time
}

// Client asks one decision point.
type Client struct {
	base      *url.URL
	raw       string
	tokenFile string
	hc        *http.Client

	mu       sync.Mutex
	endpoint string
	readAt   time.Time
	now      func() time.Time
}

// ValidURL reports why raw cannot be a decision point's identifier, or nil.
func ValidURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.User != nil:
		return errors.New("it must be an absolute URL with a host and no user")
	case u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "?") || strings.Contains(raw, "#"):
		return errors.New("it must have no query and no fragment")
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && loopback(u.Hostname()):
		return nil
	}
	return errors.New("it must be https (http only on a loopback host)")
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// New builds a client; nothing is fetched.
func New(cfg Config) (*Client, error) {
	if err := ValidURL(cfg.URL); err != nil {
		return nil, fmt.Errorf("authzen: the decision point's URL is not usable: %w", err)
	}
	u, _ := url.Parse(cfg.URL)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile) // #nosec G304 -- operator-configured path
		if err != nil {
			return nil, fmt.Errorf("authzen: ca file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("authzen: the ca file holds no certificate")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Client{base: u, raw: cfg.URL, tokenFile: cfg.TokenFile, now: cfg.Clock,
		// A decision point that redirects is not answering: the bearer goes
		// nowhere it was not sent.
		hc: &http.Client{Timeout: cfg.Timeout, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// bearer reads the token for one request; "" when none is configured.
func (c *Client) bearer() (string, error) {
	if c.tokenFile == "" {
		return "", nil
	}
	raw, err := os.ReadFile(c.tokenFile) // #nosec G304 -- operator-configured path
	if err != nil {
		return "", errors.New("authzen: the token file could not be read")
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("authzen: the token file is empty")
	}
	return tok, nil
}

// metadataURL is the well-known URI string inserted between the host and
// the path of the decision point's identifier (§9.2).
func (c *Client) metadataURL() string {
	u := *c.base
	u.Path = WellKnown + strings.TrimRight(c.base.Path, "/")
	return u.String()
}

// sameOrigin reports whether raw is a usable URL on the decision point's own
// scheme and host: an endpoint anywhere else would be sent its bearer.
func (c *Client) sameOrigin(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && ValidURL(raw) == nil && u.Scheme == c.base.Scheme && u.Host == c.base.Host
}

// evaluationURL is where evaluations are posted: what the decision point's
// metadata names, or the default path under its identifier when it
// publishes none (a 404). A metadata document that is for another decision
// point, or names an endpoint elsewhere, is not used and is an error; so is
// one that cannot be read. The answer is kept for a while.
func (c *Client) evaluationURL(ctx context.Context) (string, error) {
	c.mu.Lock()
	endpoint, fresh := c.endpoint, c.endpoint != "" && c.now().Sub(c.readAt) < metadataTTL
	c.mu.Unlock()
	if fresh {
		return endpoint, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.metadataURL(), nil)
	if err != nil {
		return "", fmt.Errorf("authzen: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", errors.New("authzen: the decision point's metadata could not be read: " + transport(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		endpoint = strings.TrimRight(c.raw, "/") + DefaultPath
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("authzen: the decision point's metadata answered HTTP %d", resp.StatusCode)
	default:
		var doc struct {
			PDP      string `json:"policy_decision_point"`
			Evaluate string `json:"access_evaluation_endpoint"`
		}
		if len(body) > maxAnswer || json.Unmarshal(body, &doc) != nil {
			return "", errors.New("authzen: the decision point's metadata is not a JSON document")
		}
		switch {
		case doc.PDP != c.raw:
			// §9.2.3: identical to the identifier it was read for, or not used.
			return "", errors.New("authzen: the metadata is for another decision point; it was not used")
		case !c.sameOrigin(doc.Evaluate):
			return "", errors.New("authzen: the metadata names no evaluation endpoint on the decision point's own host; it was not used")
		}
		endpoint = doc.Evaluate
	}
	c.mu.Lock()
	c.endpoint, c.readAt = endpoint, c.now()
	c.mu.Unlock()
	return endpoint, nil
}

// transport is an error of the HTTP client without the URL it was for.
func transport(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

func newRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Evaluate asks the decision point once. An error means there is no answer
// to act on: the decision point could not be reached, did not answer 200,
// answered something that is not a decision, or answered another request.
// The caller must take it as no permission.
func (c *Client) Evaluate(ctx context.Context, r Request) (Decision, error) {
	d := Decision{RequestID: newRequestID()}
	if r.Subject.Type == "" || r.Subject.ID == "" || r.Action.Name == "" || r.Resource.Type == "" || r.Resource.ID == "" {
		return d, errors.New("authzen: a request needs a subject, an action and a resource")
	}
	body, err := json.Marshal(r)
	if err != nil {
		return d, errors.New("authzen: the request could not be encoded")
	}
	token, err := c.bearer()
	if err != nil {
		return d, err
	}
	where, err := c.evaluationURL(ctx)
	if err != nil {
		return d, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, where, bytes.NewReader(body))
	if err != nil {
		return d, fmt.Errorf("authzen: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(HeaderRequestID, d.RequestID)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return d, errors.New("authzen: the decision point could not be reached: " + transport(err))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	// §10.1.2: anything but 200 is an error about the request or its
	// processing, never a decision.
	if resp.StatusCode != http.StatusOK {
		return d, fmt.Errorf("authzen: the decision point answered HTTP %d", resp.StatusCode)
	}
	// §10.1.3: an answer that names a request names this one.
	if echoed := resp.Header.Get(HeaderRequestID); echoed != "" && echoed != d.RequestID {
		return d, errors.New("authzen: the decision point answered another request")
	}
	var ans struct {
		Decision *bool `json:"decision"`
		Context  struct {
			ReasonAdmin json.RawMessage `json:"reason_admin"`
		} `json:"context"`
	}
	if len(raw) > maxAnswer || json.Unmarshal(raw, &ans) != nil || ans.Decision == nil {
		// §5.5: `decision` is REQUIRED and a boolean.
		return d, errors.New("authzen: the decision point's answer carries no boolean decision")
	}
	d.Permit, d.Reason = *ans.Decision, reason(ans.Context.ReasonAdmin)
	return d, nil
}

// reason renders a reason_admin for the record: a string as it is, anything
// else as compact JSON, bounded.
func reason(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		var buf bytes.Buffer
		if json.Compact(&buf, raw) != nil {
			return ""
		}
		s = buf.String()
	}
	if r := []rune(s); len(r) > maxReason {
		s = string(r[:maxReason]) + "…"
	}
	return s
}
