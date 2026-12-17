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
//
// Since PAMv2's Phase 31 it binds and execs: a minting bearer allowed to bind
// in a namespace (AllowBinding) may make and delete Secrets there, a token may
// be bound to one of them and is refused once it is gone, as the API server
// refuses a bound token whose object was deleted, and a token minted for a
// service account allowed to exec (AllowExec) may open pods/exec over
// WebSocket (v5.channel.k8s.io or v4.channel.k8s.io) on a pod the server
// holds. Behind the stream is a small shell: an interactive /bin/sh prints
// "$ " and answers each line with "ran:<line>"; `/bin/sh -c CMD` writes
// "ran:CMD" to stdout and "err:CMD" to stderr; "exit N" ends with code N;
// "cat" echoes stdin until it is closed, and "sleep" waits for the stream to
// end. Every exec is recorded (Execs).
package k8stest

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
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

	"github.com/coder/websocket"

	"github.com/morandeirachema/pamv2/internal/k8s"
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
	// Phase 31: who may make binding Secrets where ("namespace"), the
	// Secrets ("namespace/name" → object), the service accounts whose minted
	// tokens may exec, and every exec.
	binders map[string][]string
	secrets map[string]Secret
	execSAs map[string]bool
	execs   []ExecCall
	// protocols are the subprotocols the exec endpoint offers (nil: v5, v4).
	protocols []string
}

// Minted is one token the server issued through TokenRequest.
type Minted struct {
	Token          string
	ServiceAccount string // namespace/name
	Seconds        int
	ExpiresAt      time.Time
	// BoundSecret is "namespace/name" of the Secret the token is bound to,
	// "" for none; BoundUID its uid.
	BoundSecret string
	BoundUID    string
}

// Secret is one Secret the server holds.
type Secret struct {
	Namespace, Name, UID, Type string
	Labels, Annotations        map[string]string
	HasData                    bool
}

// ExecCall is one pods/exec the server opened.
type ExecCall struct {
	Namespace, Pod, Container string
	Command                   []string
	TTY                       bool
	Bearer                    string
	ServiceAccount            string // the bearer's, namespace/name
	Protocol                  string
	Resizes                   [][2]int
	Stdin                     string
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

// AllowBinding lets a minting bearer make and delete Secrets in the named
// namespaces, to bind tokens to (PAMv2's Phase 31).
func (s *Server) AllowBinding(bearer string, namespaces ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.binders == nil {
		s.binders = map[string][]string{}
	}
	s.binders[bearer] = append(s.binders[bearer], namespaces...)
}

// AllowExec lets the tokens minted for a service account ("namespace/name")
// open pods/exec.
func (s *Server) AllowExec(serviceAccount string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.execSAs == nil {
		s.execSAs = map[string]bool{}
	}
	s.execSAs[serviceAccount] = true
}

// SetExecProtocols sets the subprotocols the exec endpoint offers.
func (s *Server) SetExecProtocols(p ...string) { s.mu.Lock(); s.protocols = p; s.mu.Unlock() }

// Secrets returns every Secret the server holds, by namespace/name.
func (s *Server) Secrets() []Secret {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Secret, 0, len(s.secrets))
	for _, sec := range s.secrets {
		out = append(out, sec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace+"/"+out[i].Name < out[j].Namespace+"/"+out[j].Name })
	return out
}

// Execs returns every exec the server opened, oldest first.
func (s *Server) Execs() []ExecCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ExecCall, len(s.execs))
	for i, e := range s.execs {
		e.Command = append([]string(nil), e.Command...)
		e.Resizes = append([][2]int(nil), e.Resizes...)
		out[i] = e
	}
	return out
}

// TokenValid reports whether the server would accept tok now: issued, not
// expired, and its bound object still there.
func (s *Server) TokenValid(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.issued[tok]
	return ok && s.liveLocked(m, s.clock())
}

// liveLocked is a minted token's validity; s.mu is held.
func (s *Server) liveLocked(m Minted, now time.Time) bool {
	if !now.Before(m.ExpiresAt) {
		return false
	}
	if m.BoundSecret != "" {
		sec, ok := s.secrets[m.BoundSecret]
		if !ok || sec.UID != m.BoundUID {
			return false
		}
	}
	return true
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
	binds := s.binders[bearer]
	issued, isIssued := s.issued[bearer]
	now := s.clock()
	issuedLive := isIssued && s.liveLocked(issued, now)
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
		// Phase 31: a binder may make and delete Secrets where it binds.
		if ok && prefix == "/api/v1" && len(segs) >= 3 && segs[0] == "namespaces" && segs[2] == "secrets" && contains(binds, segs[1]) {
			switch {
			case r.Method == http.MethodPost && len(segs) == 3:
				s.createSecret(w, segs[1], body)
				return
			case r.Method == http.MethodDelete && len(segs) == 4:
				s.deleteSecret(w, segs[1], segs[3], body)
				return
			}
		}
		status(w, http.StatusForbidden, "Forbidden", "the minting service account may only create tokens for its service accounts")
		return
	case isIssued:
		if !issuedLive {
			status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized: the token has expired or its bound object is gone")
			return
		}
		if ok && len(segs) == 5 && segs[0] == "namespaces" && prefix == "/api/v1" && segs[2] == "pods" && segs[4] == "exec" {
			s.exec(w, r, segs[1], segs[3], bearer, issued.ServiceAccount)
			return
		}
	case bearer != token:
		status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
		return
	}
	if ok && len(segs) == 5 && segs[2] == "pods" && segs[4] == "exec" {
		// The vaulted bearer of Phase 40 holds no right to exec.
		status(w, http.StatusForbidden, "Forbidden", "pods/exec is forbidden for this token")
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
			BoundObjectRef    *struct {
				Kind, APIVersion, Name, UID string
			} `json:"boundObjectRef"`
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
	defer s.mu.Unlock()
	if ref := in.Spec.BoundObjectRef; ref != nil {
		// Bound to an object in the service account's namespace, which must
		// exist with that uid; the token dies with it.
		if ref.Kind != "Secret" || ref.APIVersion != "v1" {
			status(w, http.StatusBadRequest, "BadRequest", "a token may be bound to a Secret only, in this server")
			return
		}
		key := strings.SplitN(sa, "/", 2)[0] + "/" + ref.Name
		sec, ok := s.secrets[key]
		switch {
		case !ok:
			status(w, http.StatusNotFound, "NotFound", fmt.Sprintf("secrets %q not found", ref.Name))
			return
		case ref.UID != "" && ref.UID != sec.UID:
			status(w, http.StatusConflict, "Conflict", "the uid of the bound object does not match")
			return
		}
		m.BoundSecret, m.BoundUID = key, sec.UID
	}
	if s.issued == nil {
		s.issued = map[string]Minted{}
	}
	s.issued[m.Token] = m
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

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// createSecret answers POST …/namespaces/<ns>/secrets.
func (s *Server) createSecret(w http.ResponseWriter, ns string, body []byte) {
	var in struct {
		Type     string `json:"type"`
		Metadata struct {
			Name        string            `json:"name"`
			Labels      map[string]string `json:"labels"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &in); err != nil || !k8s.ValidName(in.Metadata.Name) {
		status(w, http.StatusBadRequest, "BadRequest", "a Secret with a valid name is required")
		return
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	sec := Secret{Namespace: ns, Name: in.Metadata.Name, UID: hex.EncodeToString(b), Type: in.Type,
		Labels: in.Metadata.Labels, Annotations: in.Metadata.Annotations, HasData: len(in.Data) > 0}
	s.mu.Lock()
	if s.secrets == nil {
		s.secrets = map[string]Secret{}
	}
	if _, dup := s.secrets[ns+"/"+sec.Name]; dup {
		s.mu.Unlock()
		status(w, http.StatusConflict, "AlreadyExists", fmt.Sprintf("secrets %q already exists", sec.Name))
		return
	}
	s.secrets[ns+"/"+sec.Name] = sec
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "Secret", "type": sec.Type,
		"metadata": map[string]any{"name": sec.Name, "namespace": ns, "uid": sec.UID, "labels": sec.Labels, "annotations": sec.Annotations}})
}

// deleteSecret answers DELETE …/namespaces/<ns>/secrets/<name>, honouring a
// uid precondition.
func (s *Server) deleteSecret(w http.ResponseWriter, ns, name string, body []byte) {
	var opts struct {
		Preconditions struct {
			UID string `json:"uid"`
		} `json:"preconditions"`
	}
	_ = json.Unmarshal(body, &opts)
	s.mu.Lock()
	sec, ok := s.secrets[ns+"/"+name]
	switch {
	case !ok:
		s.mu.Unlock()
		notFound(w)
		return
	case opts.Preconditions.UID != "" && opts.Preconditions.UID != sec.UID:
		s.mu.Unlock()
		status(w, http.StatusConflict, "Conflict", "Precondition failed: UID in precondition does not match the object")
		return
	}
	delete(s.secrets, ns+"/"+name)
	s.mu.Unlock()
	writeJSON(w, map[string]any{"kind": "Status", "status": "Success"})
}

// exec answers GET …/pods/<pod>/exec: a WebSocket remote-command stream to
// the small shell the package comment describes.
func (s *Server) exec(w http.ResponseWriter, r *http.Request, ns, pod, bearer, sa string) {
	s.mu.Lock()
	allowed := s.execSAs[sa]
	exists := false
	for _, o := range s.objects {
		if o.prefix == "/api/v1" && o.kind == "pods" && nsOf(o.obj) == ns && nameOf(o.obj) == pod {
			exists = true
		}
	}
	protocols := s.protocols
	s.mu.Unlock()
	switch {
	case !allowed:
		status(w, http.StatusForbidden, "Forbidden", fmt.Sprintf("User %q cannot create resource \"pods/exec\" in namespace %q", sa, ns))
		return
	case !exists:
		status(w, http.StatusNotFound, "NotFound", fmt.Sprintf("pods %q not found", pod))
		return
	}
	if protocols == nil {
		protocols = []string{k8s.StreamProtocolV5, k8s.StreamProtocolV4}
	}
	q := r.URL.Query()
	call := ExecCall{Namespace: ns, Pod: pod, Container: q.Get("container"), Command: q["command"], TTY: q.Get("tty") == "true",
		Bearer: bearer, ServiceAccount: sa}
	stderr := q.Get("stderr") == "true"
	// The handshake's SHA-1 (RFC 6455) runs outside the FIPS build's
	// enforcement, as the server's own doors run it (api.acceptWebSocket).
	var ws *websocket.Conn
	var err error
	fips140.WithoutEnforcement(func() { ws, err = websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: protocols}) })
	if err != nil {
		return
	}
	call.Protocol = ws.Subprotocol()
	s.mu.Lock()
	idx := len(s.execs)
	s.execs = append(s.execs, call)
	s.mu.Unlock()
	note := func(f func(*ExecCall)) { s.mu.Lock(); f(&s.execs[idx]); s.mu.Unlock() }
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var wmu sync.Mutex
	send := func(ch byte, p []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		_ = ws.Write(ctx, websocket.MessageBinary, append([]byte{ch}, p...))
	}
	finish := func(code int) {
		st := map[string]any{"metadata": map[string]any{}, "status": "Success"}
		if code != 0 {
			st = map[string]any{"metadata": map[string]any{}, "status": "Failure", "reason": "NonZeroExitCode",
				"message": fmt.Sprintf("command terminated with non-zero exit code: exit status %d", code),
				"details": map[string]any{"causes": []map[string]any{{"reason": "ExitCode", "message": strconv.Itoa(code)}}}}
		}
		b, _ := json.Marshal(st)
		send(3, b)
		wmu.Lock()
		_ = ws.Close(websocket.StatusNormalClosure, "")
		wmu.Unlock()
	}
	// stdin arrives as lines for the interactive shell, as it came for
	// "cat", and is dropped for anything else; a closed stdin (v5's 255 0) or
	// a closed stream ends it.
	cmd := call.Command
	interactive := len(cmd) == 1 && cmd[0] == "/bin/sh"
	catting := len(cmd) == 3 && cmd[2] == "cat"
	lines := make(chan string, 16)
	raw := make(chan []byte, 16)
	go func() {
		// stdin ends once (closed by the client, or with the stream); the
		// stream is read to its end either way, as the API server reads it,
		// so a close frame is answered.
		var once sync.Once
		endStdin := func() { once.Do(func() { close(lines); close(raw) }) }
		defer endStdin()
		stdinOpen := true
		var buf bytes.Buffer
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				cancel()
				return
			}
			if len(data) == 0 {
				continue
			}
			switch data[0] {
			case 0:
				if !stdinOpen {
					continue
				}
				note(func(c *ExecCall) { c.Stdin += string(data[1:]) })
				switch {
				case catting:
					raw <- append([]byte(nil), data[1:]...)
				case interactive:
					buf.Write(data[1:])
					for {
						b := buf.Bytes()
						i := bytes.IndexAny(b, "\r\n")
						if i < 0 {
							break
						}
						line := string(b[:i])
						buf.Next(i + 1)
						if line != "" {
							lines <- line
						}
					}
				}
			case 4:
				var sz struct{ Width, Height int }
				if json.Unmarshal(data[1:], &sz) == nil {
					note(func(c *ExecCall) { c.Resizes = append(c.Resizes, [2]int{sz.Width, sz.Height}) })
				}
			case 255:
				if len(data) > 1 && data[1] == 0 {
					stdinOpen = false
					endStdin()
				}
			}
		}
	}()
	exitOf := func(cmd string) (int, bool) {
		if n, found := strings.CutPrefix(cmd, "exit"); found {
			code, _ := strconv.Atoi(strings.TrimSpace(n))
			return code, true
		}
		return 0, false
	}
	if interactive {
		send(1, []byte("$ "))
		for line := range lines {
			if code, ok := exitOf(line); ok {
				finish(code)
				return
			}
			send(1, []byte("ran:"+line+"\r\n$ "))
		}
		if ctx.Err() == nil {
			finish(0)
		}
		return
	}
	if len(cmd) != 3 || cmd[0] != "/bin/sh" || cmd[1] != "-c" {
		send(2, []byte("unsupported command\n"))
		finish(126)
		return
	}
	switch c := cmd[2]; {
	case c == "cat":
		for b := range raw {
			send(1, b)
		}
		if ctx.Err() == nil { // stdin ended, not the stream
			finish(0)
		}
	case c == "sleep":
		<-ctx.Done()
	default:
		if code, ok := exitOf(c); ok {
			finish(code)
			return
		}
		send(1, []byte("ran:"+c+"\n"))
		if stderr {
			send(2, []byte("err:"+c+"\n"))
		}
		finish(0)
	}
}
