// Package k8stest is an in-process Kubernetes API server for tests: TLS, one
// bearer it accepts, namespaced objects it serves with label selection and
// paging, pod logs, the strategic-merge PATCH a rollout restart sends, and a
// record of every request it saw. It is enough of the API for discovery
// (Phase 37) and the k8s_* tools (Phase 40), and answers 404 or 405 to
// everything else — exec, attach, port-forward and proxy included.
//
// Since Phase 60 it also mints: a minting bearer (AllowMinting) may ask the
// TokenRequest subresource for tokens of the service accounts it names, and
// nothing else (403, as RBAC granting only serviceaccounts/token answers);
// each token it issues is accepted until it expires, by the server's clock
// (SetNow).
package k8stest

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s"
)

// Request is one request the server saw.
type Request struct {
	Method, Path, Query, Auth, ContentType, Body string
}

// object is one stored object: where its kind lives (/api/v1 or
// /apis/<group>/<version>), the kind's plural name, and the object.
type object struct {
	prefix, kind string
	obj          map[string]any
}

// Server is the fake API server.
type Server struct {
	*httptest.Server
	mu       sync.Mutex
	token    string
	objects  []object
	logs     map[string]string
	pageSize int
	reqs     []Request
	// minting: a minting bearer and the service accounts it may mint for
	// ("namespace/name"); issued: every token minted, by token.
	minters map[string][]string
	issued  map[string]Minted
	now     func() time.Time
}

// Minted is one token the server issued through TokenRequest.
type Minted struct {
	Token          string
	ServiceAccount string // namespace/name
	Seconds        int
	ExpiresAt      time.Time
}

// AllowMinting lets bearer ask TokenRequest for the named service accounts
// ("namespace/name"), and nothing else.
func (s *Server) AllowMinting(bearer string, serviceAccounts ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.minters == nil {
		s.minters = map[string][]string{}
	}
	s.minters[bearer] = append(s.minters[bearer], serviceAccounts...)
}

// Minted returns every token issued, in order.
func (s *Server) Minted() []Minted {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Minted, 0, len(s.issued))
	for _, m := range s.issued {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ExpiresAt.Before(out[j].ExpiresAt) || (out[i].ExpiresAt.Equal(out[j].ExpiresAt) && out[i].Token < out[j].Token)
	})
	return out
}

// SetNow sets the clock issued tokens expire by.
func (s *Server) SetNow(now func() time.Time) { s.mu.Lock(); s.now = now; s.mu.Unlock() }

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// New starts a server that accepts only `Bearer <token>`.
func New(t *testing.T, token string) *Server {
	t.Helper()
	s := &Server{token: token, logs: map[string]string{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// CA is the PEM of the server's certificate, the bundle a client must trust.
func (s *Server) CA() []byte { return PEM(s.Certificate()) }

// PEM encodes a certificate as a PEM bundle.
func PEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// Config is a client configuration for this server with the given token source.
func (s *Server) Config(tok k8s.TokenSource) k8s.Config {
	return k8s.Config{URL: s.URL, CA: s.CA(), Token: tok}
}

// SetToken changes the bearer the server accepts (a rotated token).
func (s *Server) SetToken(tok string) { s.mu.Lock(); s.token = tok; s.mu.Unlock() }

// SetPageSize makes the server page at n items whatever limit the client asks.
func (s *Server) SetPageSize(n int) { s.mu.Lock(); s.pageSize = n; s.mu.Unlock() }

// AddPod adds a pod. owner is "Kind/name" of its controller or "" for none.
func (s *Server) AddPod(namespace, name, serviceAccount string, labels map[string]string, owner string) {
	meta := map[string]any{"name": name, "namespace": namespace, "labels": labels}
	if owner != "" {
		kind, oname, _ := strings.Cut(owner, "/")
		meta["ownerReferences"] = []map[string]any{{"kind": kind, "name": oname, "controller": true}}
	}
	s.add("/api/v1", "pods", map[string]any{
		"metadata": meta, "spec": map[string]any{"serviceAccountName": serviceAccount}, "status": map[string]any{"phase": "Running"},
	})
}

// AddObject adds an object of a kind (its plural name) in a group and version
// ("" group = the core API). obj must carry metadata.name; metadata.namespace
// is set from namespace.
func (s *Server) AddObject(group, version, kind, namespace string, obj map[string]any) {
	md, _ := obj["metadata"].(map[string]any)
	if md == nil {
		md = map[string]any{}
		obj["metadata"] = md
	}
	md["namespace"] = namespace
	s.add(prefixOf(group, version), kind, obj)
}

func (s *Server) add(prefix, kind string, obj map[string]any) {
	s.mu.Lock()
	s.objects = append(s.objects, object{prefix, kind, obj})
	s.mu.Unlock()
}

func prefixOf(group, version string) string {
	if group == "" {
		return "/api/" + version
	}
	return "/apis/" + group + "/" + version
}

// Object returns a copy of a stored object, or nil (to inspect a patch).
func (s *Server) Object(group, version, kind, namespace, name string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.objects {
		if o.prefix == prefixOf(group, version) && o.kind == kind && nsOf(o.obj) == namespace && nameOf(o.obj) == name {
			b, _ := json.Marshal(o.obj)
			var out map[string]any
			_ = json.Unmarshal(b, &out)
			return out
		}
	}
	return nil
}

// SetLog sets what a pod's container logs ("" container = the default one).
func (s *Server) SetLog(namespace, pod, container, text string) {
	s.mu.Lock()
	s.logs[namespace+"/"+pod+"/"+container] = text
	s.mu.Unlock()
}

// RemovePods removes every pod of a service account in a namespace.
func (s *Server) RemovePods(namespace, serviceAccount string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.objects[:0]
	for _, o := range s.objects {
		if o.kind == "pods" && nsOf(o.obj) == namespace && o.obj["spec"].(map[string]any)["serviceAccountName"] == serviceAccount {
			continue
		}
		kept = append(kept, o)
	}
	s.objects = kept
}

// Requests returns what the server saw, oldest first.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization"),
		ContentType: r.Header.Get("Content-Type"), Body: string(body)})
	token := s.token
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	mints, minter := s.minters[bearer]
	issued, isIssued := s.issued[bearer]
	now := s.clock()
	s.mu.Unlock()

	prefix, segs, ok := route(r.URL.EscapedPath())
	switch {
	case bearer == "" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "):
		status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
		return
	case minter:
		// A minting bearer may create tokens for its service accounts, and do
		// nothing else.
		if ok && r.Method == http.MethodPost && prefix == "/api/v1" && len(segs) == 5 && segs[0] == "namespaces" && segs[2] == "serviceaccounts" && segs[4] == "token" {
			sa := segs[1] + "/" + segs[3]
			for _, allowed := range mints {
				if allowed == sa {
					s.tokenRequest(w, sa, body, now)
					return
				}
			}
		}
		status(w, http.StatusForbidden, "Forbidden", "the minting service account may only create tokens for its service accounts")
		return
	case isIssued:
		if !now.Before(issued.ExpiresAt) {
			status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized: the token has expired")
			return
		}
	case bearer != token:
		status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
		return
	}
	if !ok {
		notFound(w)
		return
	}
	switch {
	case len(segs) == 1: // /api/v1/<kind>: every namespace
		s.list(w, r, prefix, "", segs[0])
	case len(segs) == 3 && segs[0] == "namespaces":
		s.list(w, r, prefix, segs[1], segs[2])
	case len(segs) == 4 && segs[0] == "namespaces":
		s.one(w, r, prefix, segs[1], segs[2], segs[3], body)
	case len(segs) == 5 && segs[0] == "namespaces" && prefix == "/api/v1" && segs[2] == "pods" && segs[4] == "log":
		s.log(w, r, segs[1], segs[3])
	default:
		notFound(w)
	}
}

// route splits /api/v1/… or /apis/<group>/<version>/… into the prefix and the
// unescaped segments after it.
func route(escaped string) (prefix string, segs []string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(escaped, "/"), "/")
	for i, p := range parts {
		u, err := url.PathUnescape(p)
		if err != nil || u == "" {
			return "", nil, false
		}
		parts[i] = u
	}
	switch {
	case len(parts) >= 3 && parts[0] == "api":
		return "/api/" + parts[1], parts[2:], true
	case len(parts) >= 4 && parts[0] == "apis":
		return "/apis/" + parts[1] + "/" + parts[2], parts[3:], true
	}
	return "", nil, false
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, prefix, ns, kind string) {
	if r.Method != http.MethodGet {
		status(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	s.mu.Lock()
	pageSize := s.pageSize
	var match []map[string]any
	for _, o := range s.objects {
		if o.prefix != prefix || o.kind != kind || (ns != "" && nsOf(o.obj) != ns) {
			continue
		}
		if selects(r.URL.Query().Get("labelSelector"), labelsOf(o.obj)) {
			match = append(match, o.obj)
		}
	}
	s.mu.Unlock()
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if pageSize > 0 && (limit == 0 || pageSize < limit) {
		limit = pageSize
	}
	start, _ := strconv.Atoi(r.URL.Query().Get("continue"))
	if start > len(match) {
		start = len(match)
	}
	end := len(match)
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	next := ""
	if end < len(match) {
		next = strconv.Itoa(end)
	}
	writeJSON(w, map[string]any{
		"kind": "List", "apiVersion": "v1",
		"metadata": map[string]any{"continue": next},
		"items":    match[start:end],
	})
}

func (s *Server) one(w http.ResponseWriter, r *http.Request, prefix, ns, kind, name string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var obj map[string]any
	for _, o := range s.objects {
		if o.prefix == prefix && o.kind == kind && nsOf(o.obj) == ns && nameOf(o.obj) == name {
			obj = o.obj
		}
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPatch:
		if prefix != "/apis/apps/v1" || (kind != "deployments" && kind != "statefulsets" && kind != "daemonsets") {
			status(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
			return
		}
		if r.Header.Get("Content-Type") != "application/strategic-merge-patch+json" {
			status(w, http.StatusUnsupportedMediaType, "UnsupportedMediaType", "the body of the request was in an unknown format")
			return
		}
		if obj == nil {
			break
		}
		var patch struct {
			Spec struct {
				Template struct {
					Metadata struct {
						Annotations map[string]string `json:"annotations"`
					} `json:"metadata"`
				} `json:"template"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(body, &patch); err != nil {
			status(w, http.StatusBadRequest, "BadRequest", "the patch is not JSON")
			return
		}
		ann := dig(obj, "spec", "template", "metadata", "annotations")
		for k, v := range patch.Spec.Template.Metadata.Annotations {
			ann[k] = v
		}
		md := obj["metadata"].(map[string]any)
		g, _ := md["generation"].(float64)
		md["generation"] = g + 1
	default:
		status(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	if obj == nil {
		notFound(w)
		return
	}
	writeJSON(w, obj)
}

func (s *Server) log(w http.ResponseWriter, r *http.Request, ns, pod string) {
	if r.Method != http.MethodGet {
		status(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	s.mu.Lock()
	text, ok := s.logs[ns+"/"+pod+"/"+r.URL.Query().Get("container")]
	s.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	// A log may echo the bearer that read it ({{bearer}}): an application
	// that logs its credential, whatever token the reader presented.
	text = strings.ReplaceAll(text, "{{bearer}}", strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if n, err := strconv.Atoi(r.URL.Query().Get("tailLines")); err == nil && n >= 0 {
		lines := strings.SplitAfter(text, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) > n {
			lines = lines[len(lines)-n:]
		}
		text = strings.Join(lines, "")
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("limitBytes")); err == nil && n > 0 && len(text) > n {
		text = text[:n]
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, text) // #nosec G705 -- a test API server's text/plain log, which echoes the reader's own bearer on purpose (Phase 60: the scrubbing proof)
}

// dig returns the map at a path in obj, creating it.
func dig(obj map[string]any, path ...string) map[string]any {
	m := obj
	for _, p := range path {
		next, ok := m[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[p] = next
		}
		m = next
	}
	return m
}

func nsOf(obj map[string]any) string {
	ns, _ := obj["metadata"].(map[string]any)["namespace"].(string)
	return ns
}

func nameOf(obj map[string]any) string {
	n, _ := obj["metadata"].(map[string]any)["name"].(string)
	return n
}

func labelsOf(obj map[string]any) map[string]string {
	switch l := obj["metadata"].(map[string]any)["labels"].(type) {
	case map[string]string:
		return l
	case map[string]any:
		out := map[string]string{}
		for k, v := range l {
			out[k], _ = v.(string)
		}
		return out
	}
	return nil
}

// selects applies a selector of `key`, `!key`, `key=value`, `key==value` and
// `key!=value` terms.
func selects(sel string, labels map[string]string) bool {
	if sel == "" {
		return true
	}
	for _, term := range strings.Split(sel, ",") {
		if k, found := strings.CutPrefix(term, "!"); found {
			if _, has := labels[k]; has {
				return false
			}
			continue
		}
		if k, v, ne := strings.Cut(term, "!="); ne {
			if labels[k] == v {
				return false
			}
			continue
		}
		k, v, eq := strings.Cut(term, "=")
		v = strings.TrimPrefix(v, "=")
		got, has := labels[k]
		if !has || (eq && got != v) {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// tokenRequest answers POST …/serviceaccounts/<name>/token: a fresh token for
// the service account, valid for spec.expirationSeconds (at least ten minutes,
// as the API server requires).
func (s *Server) tokenRequest(w http.ResponseWriter, sa string, body []byte, now time.Time) {
	var in struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Spec       struct {
			ExpirationSeconds int `json:"expirationSeconds"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(body, &in); err != nil || in.Kind != "TokenRequest" || in.APIVersion != "authentication.k8s.io/v1" {
		status(w, http.StatusBadRequest, "BadRequest", "a TokenRequest of authentication.k8s.io/v1 is required")
		return
	}
	if in.Spec.ExpirationSeconds < 600 {
		status(w, http.StatusUnprocessableEntity, "Invalid", "spec.expirationSeconds: Invalid value: may not specify a duration less than 10 minutes")
		return
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	m := Minted{Token: "minted-" + hex.EncodeToString(b), ServiceAccount: sa, Seconds: in.Spec.ExpirationSeconds,
		ExpiresAt: now.Add(time.Duration(in.Spec.ExpirationSeconds) * time.Second).UTC().Truncate(time.Second)}
	s.mu.Lock()
	if s.issued == nil {
		s.issued = map[string]Minted{}
	}
	s.issued[m.Token] = m
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
		"spec":   map[string]any{"expirationSeconds": in.Spec.ExpirationSeconds},
		"status": map[string]any{"token": m.Token, "expirationTimestamp": m.ExpiresAt.Format(time.RFC3339)}})
}

func notFound(w http.ResponseWriter) {
	status(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
}

func status(w http.ResponseWriter, code int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "status": "Failure", "reason": reason, "message": message, "code": code})
}
