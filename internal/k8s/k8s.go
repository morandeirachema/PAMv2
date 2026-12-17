// Package k8s is the one Kubernetes API client of pam-server, standard
// library only: the agent broker's (PAMvMCP Phase 37: discovery of labelled
// pods; Phase 40: the k8s_* tools with a vaulted service-account token; Phase
// 60: per-call tokens by TokenRequest) and, since PAMv2's Phase 8, the
// server's brokered get/logs/apply/delete (operations.go, PAMv1 Phase 155),
// whose own client gave way, and since PAMv2's Phase 31 a person's exec
// session in a pod (exec.go, the SSH gateway's alone: no agent tool reaches
// it). It does NOT vendor k8s.io/client-go: what is
// brokered is a handful of discrete request shapes, and an authenticated JSON
// request over TLS is not cryptographic verification this project should not
// own.
//
// Every request goes to the one configured API server: TLS 1.2+ against the
// cluster CA, no proxy from the environment (the bearer must not be routed
// through anything the operator did not configure), redirects never followed
// (a 3xx could carry the bearer elsewhere), a timeout, and a bounded body. The
// bearer is asked of a TokenSource on every request, because projected
// service-account tokens rotate under a running pod.
package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// ServiceAccountDir is where Kubernetes mounts a pod's service-account token,
// CA bundle and namespace.
const ServiceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

const (
	// DefaultTimeout bounds one request, connect to last byte.
	DefaultTimeout = 10 * time.Second
	// DefaultMaxBytes bounds one response body.
	DefaultMaxBytes = 8 << 20
	// maxTokenBytes bounds a token file; a service-account JWT is a few KiB.
	maxTokenBytes = 64 << 10
	// maxPages bounds a paged listing, so a server that never stops answering
	// `continue` cannot keep a request alive forever.
	maxPages = 200
	// pageSize is the `limit` of one page.
	pageSize = 500
)

var (
	// ErrRedirect is a 3xx from the API server: never followed.
	ErrRedirect = errors.New("k8s: the API server answered with a redirect; not followed")
	// ErrTooLarge is a response body over the bound.
	ErrTooLarge = errors.New("k8s: response body over the bound")
)

// StatusError is a non-2xx answer, with the API server's reason and message
// (bounded, control characters removed) so it can be logged or audited as is.
type StatusError struct {
	Code    int
	Reason  string
	Message string
}

func (e *StatusError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("k8s: API server answered %d %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("k8s: API server answered %d %s: %s", e.Code, e.Reason, e.Message)
}

// TokenSource returns the bearer for one request.
type TokenSource func() (string, error)

// FileToken re-reads path on every call: a projected token is replaced on disk
// before it expires, and a client that cached the first one would start
// failing an hour later.
func FileToken(path string) TokenSource {
	return func() (string, error) {
		f, err := os.Open(filepath.Clean(path))
		if err != nil {
			return "", fmt.Errorf("k8s: token file: %w", err)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
		if err != nil {
			return "", fmt.Errorf("k8s: token file: %w", err)
		}
		if len(b) > maxTokenBytes {
			return "", errors.New("k8s: token file is larger than any service-account token")
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" || strings.ContainsFunc(tok, unicode.IsSpace) {
			return "", errors.New("k8s: token file is empty or not one token")
		}
		return tok, nil
	}
}

// StaticToken is a fixed bearer (a vaulted service-account token, opened for
// one call).
func StaticToken(tok string) TokenSource {
	return func() (string, error) {
		if tok == "" {
			return "", errors.New("k8s: empty token")
		}
		return tok, nil
	}
}

// Config locates one API server.
type Config struct {
	// URL is the API server, https://host[:port], no path, query or user info.
	URL string
	// CA is the PEM bundle the server's certificate must chain to; nil uses
	// the system roots.
	CA []byte
	// Token is asked for the bearer of each request.
	Token TokenSource
	// Timeout bounds one request (0 = DefaultTimeout); MaxBytes one response
	// body (0 = DefaultMaxBytes).
	Timeout  time.Duration
	MaxBytes int64
	// InsecureSkipVerify disables the verification of the API server's
	// certificate (demos, kind): the server's PAM_K8S_INSECURE_SKIP_VERIFY, a
	// deliberate, loudly logged opt-in, never a default.
	InsecureSkipVerify bool
}

// InCluster is the configuration a pod gets from its own service account: the
// API server from KUBERNETES_SERVICE_HOST/PORT, the mounted CA and the mounted
// token (re-read per request).
func InCluster() (Config, error) { return InClusterAt(ServiceAccountDir) }

// InClusterAt is InCluster with the mount directory named (tests).
func InClusterAt(dir string) (Config, error) {
	host, port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")), strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return Config{}, errors.New("k8s: in-cluster: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set (not running in a pod?)")
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt")) // #nosec G304 -- the fixed service-account mount
	if err != nil {
		return Config{}, fmt.Errorf("k8s: in-cluster CA (is automountServiceAccountToken off?): %w", err)
	}
	tok := FileToken(filepath.Join(dir, "token"))
	if _, err := tok(); err != nil {
		return Config{}, err
	}
	return Config{URL: "https://" + net.JoinHostPort(host, port), CA: ca, Token: tok}, nil
}

// FromFiles is an explicit API server with a CA file and a token file (the
// token re-read per request), for an instance outside the cluster.
func FromFiles(apiURL, caFile, tokenFile string) (Config, error) {
	ca, err := os.ReadFile(filepath.Clean(caFile))
	if err != nil {
		return Config{}, fmt.Errorf("k8s: CA file: %w", err)
	}
	tok := FileToken(tokenFile)
	if _, err := tok(); err != nil {
		return Config{}, err
	}
	return Config{URL: apiURL, CA: ca, Token: tok}, nil
}

// Client talks to one API server.
type Client struct {
	base  *url.URL
	hc    *http.Client
	token TokenSource
	max   int64
}

// ValidateURL is the API server URL rule, https://host[:port] and nothing
// else; it returns the URL with no trailing slash. A k8s target is held to it
// when created (Phase 40), so a target that exists is one a client can reach.
func ValidateURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", errors.New("k8s: the API server URL must be https://host[:port] with no path, user info, query or fragment")
	}
	u.Path = ""
	return u.String(), nil
}

// ValidateCA checks a CA bundle holds at least one PEM certificate; an empty
// bundle is valid and trusts the system roots.
func ValidateCA(ca []byte) error {
	_, err := caPool(ca)
	return err
}

func caPool(ca []byte) (*x509.CertPool, error) {
	if len(ca) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("k8s: the CA bundle holds no PEM certificate")
	}
	return pool, nil
}

// New validates cfg and builds the client.
func New(cfg Config) (*Client, error) {
	if _, err := ValidateURL(cfg.URL); err != nil {
		return nil, err
	}
	u, _ := url.Parse(cfg.URL)
	if cfg.Token == nil {
		return nil, errors.New("k8s: no token source")
	}
	pool, err := caPool(cfg.CA)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, InsecureSkipVerify: cfg.InsecureSkipVerify} // #nosec G402 -- InsecureSkipVerify is the explicit opt-in PAM_K8S_INSECURE_SKIP_VERIFY, default false
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	max := cfg.MaxBytes
	if max <= 0 {
		max = DefaultMaxBytes
	}
	tr := &http.Transport{
		Proxy:               nil, // never HTTPS_PROXY: the bearer goes to the API server only
		TLSClientConfig:     tc,
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	u.Path = ""
	return &Client{base: u, hc: hc, token: cfg.Token, max: max}, nil
}

// String is the API server's URL, for a log line.
func (c *Client) String() string { return c.base.String() }

// Response is one answer: the status, the content type and the body, cut at
// the bound with Truncated set (Do's caller decides whether a cut body is an
// error: a JSON document is, a log tail need not be).
type Response struct {
	Status      int
	ContentType string
	Body        []byte
	Truncated   bool
}

// Path joins escaped segments into an API path: Path("api", "v1",
// "namespaces", ns, "pods") is /api/v1/namespaces/<ns>/pods with ns escaped,
// so a segment can never add one of its own.
func Path(segments ...string) string {
	var b strings.Builder
	for _, s := range segments {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(s))
	}
	return b.String()
}

// Do sends one request to path (from Path) and reads the answer. A 3xx is
// ErrRedirect, a non-2xx a *StatusError; the body is bounded.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body []byte, contentType string) (*Response, error) {
	return c.do(ctx, method, path, query, body, contentType, "application/json")
}

// do is Do with the Accept header named: a pod's log is text, not JSON.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body []byte, contentType, accept string) (*Response, error) {
	return c.request(ctx, method, path, query, body, contentType, accept, "")
}

// request is do with a User-Agent, when one is named.
func (c *Client) request(ctx context.Context, method, path string, query url.Values, body []byte, contentType, accept, userAgent string) (*Response, error) {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "//") || strings.ContainsAny(path, "?#") {
		return nil, errors.New("k8s: malformed API path")
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	u := *c.base
	u.RawPath = path
	if u.Path, err = url.PathUnescape(path); err != nil {
		return nil, errors.New("k8s: malformed API path")
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, fmt.Errorf("k8s: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", accept)
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("k8s: %s %s: %w", method, path, unwrapURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, ErrRedirect
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, c.max+1))
	if err != nil {
		return nil, fmt.Errorf("k8s: reading the answer: %w", err)
	}
	out := &Response{Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Body: b}
	if int64(len(b)) > c.max {
		out.Body, out.Truncated = b[:c.max], true
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return out, statusError(resp.StatusCode, out.Body)
	}
	return out, nil
}

// GetJSON GETs path and decodes a whole JSON document into out; a body over
// the bound is ErrTooLarge, never a half-decoded value.
func (c *Client) GetJSON(ctx context.Context, path string, query url.Values, out any) error {
	r, err := c.Do(ctx, http.MethodGet, path, query, nil, "")
	if err != nil {
		return err
	}
	if r.Truncated {
		return ErrTooLarge
	}
	if err := json.Unmarshal(r.Body, out); err != nil {
		return fmt.Errorf("k8s: decoding the answer: %w", err)
	}
	return nil
}

// list is the paged-listing envelope every Kubernetes list shares.
type list struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []json.RawMessage `json:"items"`
}

// List walks a paged listing (`limit` + `continue`), handing each raw item to
// fn. At most maxPages pages are read.
func (c *Client) List(ctx context.Context, path string, query url.Values, fn func(item json.RawMessage) error) error {
	q := url.Values{}
	for k, v := range query {
		q[k] = append([]string(nil), v...)
	}
	q.Set("limit", fmt.Sprint(pageSize))
	for page := 0; page < maxPages; page++ {
		var l list
		if err := c.GetJSON(ctx, path, q, &l); err != nil {
			return err
		}
		for _, it := range l.Items {
			if err := fn(it); err != nil {
				return err
			}
		}
		if l.Metadata.Continue == "" {
			return nil
		}
		q.Set("continue", l.Metadata.Continue)
	}
	return fmt.Errorf("k8s: listing %s did not end after %d pages", path, maxPages)
}

// Pod is what discovery needs of a pod.
type Pod struct {
	Namespace      string            `json:"namespace"`
	Name           string            `json:"name"`
	Labels         map[string]string `json:"labels,omitempty"`
	ServiceAccount string            `json:"service_account"`
	// Workload is the controller that owns the pod, as Kind/name: a
	// ReplicaSet's Deployment when the pod-template-hash says so, else the
	// owner as it is, else the pod itself.
	Workload string `json:"workload"`
	Phase    string `json:"phase,omitempty"`
}

type podJSON struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []struct {
			Kind       string `json:"kind"`
			Name       string `json:"name"`
			Controller *bool  `json:"controller"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		ServiceAccountName string `json:"serviceAccountName"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

// ListPods lists the pods matching selector in namespace ("" = every
// namespace, which needs cluster-wide list rights).
func (c *Client) ListPods(ctx context.Context, namespace, selector string) ([]Pod, error) {
	path := Path("api", "v1", "pods")
	if namespace != "" {
		if !ValidNamespace(namespace) {
			return nil, errors.New("k8s: invalid namespace name")
		}
		path = Path("api", "v1", "namespaces", namespace, "pods")
	}
	q := url.Values{}
	if selector != "" {
		q.Set("labelSelector", selector)
	}
	var pods []Pod
	err := c.List(ctx, path, q, func(raw json.RawMessage) error {
		var p podJSON
		if err := json.Unmarshal(raw, &p); err != nil {
			return fmt.Errorf("k8s: decoding a pod: %w", err)
		}
		sa := p.Spec.ServiceAccountName
		if sa == "" {
			sa = "default" // what the API server assigns when the spec names none
		}
		pods = append(pods, Pod{
			Namespace: p.Metadata.Namespace, Name: p.Metadata.Name, Labels: p.Metadata.Labels,
			ServiceAccount: sa, Workload: workloadOf(p), Phase: p.Status.Phase,
		})
		return nil
	})
	return pods, err
}

func workloadOf(p podJSON) string {
	for _, o := range p.Metadata.OwnerReferences {
		if o.Controller == nil || !*o.Controller {
			continue
		}
		if o.Kind == "ReplicaSet" {
			if h := p.Metadata.Labels["pod-template-hash"]; h != "" && strings.HasSuffix(o.Name, "-"+h) {
				return "Deployment/" + strings.TrimSuffix(o.Name, "-"+h)
			}
		}
		return o.Kind + "/" + o.Name
	}
	return "Pod/" + p.Metadata.Name
}

// ServiceAccountSubject is the `sub` of a service-account token:
// system:serviceaccount:<namespace>:<name>.
func ServiceAccountSubject(namespace, serviceAccount string) string {
	return "system:serviceaccount:" + namespace + ":" + serviceAccount
}

// ParseServiceAccountSubject is the inverse of ServiceAccountSubject; ok is
// false for any other subject.
func ParseServiceAccountSubject(sub string) (namespace, serviceAccount string, ok bool) {
	rest, found := strings.CutPrefix(sub, "system:serviceaccount:")
	if !found {
		return "", "", false
	}
	namespace, serviceAccount, found = strings.Cut(rest, ":")
	if !found || !ValidNamespace(namespace) || !ValidServiceAccount(serviceAccount) {
		return "", "", false
	}
	return namespace, serviceAccount, true
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// ValidNamespace is the namespace name rule (an RFC 1123 label).
func ValidNamespace(s string) bool { return len(s) <= 63 && dnsLabel.MatchString(s) }

// ValidServiceAccount is the service-account name rule (an RFC 1123 subdomain).
func ValidServiceAccount(s string) bool { return len(s) <= 253 && dnsSubdomain.MatchString(s) }

// statusError reads a metav1.Status body when there is one.
func statusError(code int, body []byte) error {
	var st struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &st)
	reason := clip(st.Reason, 64)
	if reason == "" {
		reason = http.StatusText(code)
	}
	return &StatusError{Code: code, Reason: reason, Message: clip(st.Message, 200)}
}

// clip removes control characters and bounds s to n runes.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// unwrapURLError drops the *url.Error wrapper, whose text repeats the full
// URL (query included) into every log line.
func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
