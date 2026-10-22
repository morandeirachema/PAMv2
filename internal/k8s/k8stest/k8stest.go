// Package k8stest is an in-process Kubernetes API server for tests: TLS, one
// bearer it accepts, namespaced objects it serves with label selection and
// paging, pod logs, the strategic-merge PATCH a rollout restart sends, and a
// record of every request it saw. It is enough of the API for discovery
// (Phase 37) and the k8s_* tools (Phase 40), and answers 404 or 405 to
// everything else — exec, attach, port-forward and proxy included.
package k8stest

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/k8s"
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
	s.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+token {
		status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
		return
	}
	prefix, segs, ok := route(r.URL.EscapedPath())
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
	_, _ = io.WriteString(w, text)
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

func notFound(w http.ResponseWriter) {
	status(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
}

func status(w http.ResponseWriter, code int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "status": "Failure", "reason": reason, "message": message, "code": code})
}
