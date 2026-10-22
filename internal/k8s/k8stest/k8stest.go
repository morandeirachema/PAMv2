// Package k8stest is an in-process Kubernetes API server for tests: TLS, one
// bearer it accepts, pods it serves with label selection and paging, and a
// record of every request it saw. It is enough of the API for discovery
// (Phase 37) and nothing more.
package k8stest

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/k8s"
)

// Request is one request the server saw.
type Request struct {
	Method, Path, Query, Auth string
}

// Server is the fake API server.
type Server struct {
	*httptest.Server
	mu       sync.Mutex
	token    string
	pods     []map[string]any
	pageSize int
	reqs     []Request
}

// New starts a server that accepts only `Bearer <token>`.
func New(t *testing.T, token string) *Server {
	t.Helper()
	s := &Server{token: token}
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
	s.mu.Lock()
	s.pods = append(s.pods, map[string]any{
		"metadata": meta, "spec": map[string]any{"serviceAccountName": serviceAccount}, "status": map[string]any{"phase": "Running"},
	})
	s.mu.Unlock()
}

// RemovePods removes every pod of a service account in a namespace.
func (s *Server) RemovePods(namespace, serviceAccount string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.pods[:0]
	for _, p := range s.pods {
		m := p["metadata"].(map[string]any)
		if m["namespace"] == namespace && p["spec"].(map[string]any)["serviceAccountName"] == serviceAccount {
			continue
		}
		kept = append(kept, p)
	}
	s.pods = kept
}

// Requests returns what the server saw, oldest first.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization")})
	token, pageSize := s.token, s.pageSize
	pods := append([]map[string]any(nil), s.pods...)
	s.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+token {
		status(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
		return
	}
	ns, ok := podsPath(r.URL.Path)
	if !ok || r.Method != http.MethodGet {
		status(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
		return
	}
	sel := r.URL.Query().Get("labelSelector")
	var match []map[string]any
	for _, p := range pods {
		m := p["metadata"].(map[string]any)
		if ns != "" && m["namespace"] != ns {
			continue
		}
		if selects(sel, m["labels"].(map[string]string)) {
			match = append(match, p)
		}
	}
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
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "PodList", "apiVersion": "v1",
		"metadata": map[string]any{"continue": next},
		"items":    match[start:end],
	})
}

// podsPath recognises /api/v1/pods and /api/v1/namespaces/<ns>/pods.
func podsPath(p string) (namespace string, ok bool) {
	if p == "/api/v1/pods" {
		return "", true
	}
	rest, found := strings.CutPrefix(p, "/api/v1/namespaces/")
	if !found {
		return "", false
	}
	ns, tail, found := strings.Cut(rest, "/")
	return ns, found && tail == "pods" && ns != ""
}

// selects applies a selector of `key` (exists) or `key=value` terms.
func selects(sel string, labels map[string]string) bool {
	if sel == "" {
		return true
	}
	for _, term := range strings.Split(sel, ",") {
		k, v, eq := strings.Cut(term, "=")
		got, has := labels[k]
		if !has || (eq && got != v) {
			return false
		}
	}
	return true
}

func status(w http.ResponseWriter, code int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "status": "Failure", "reason": reason, "message": message, "code": code})
}
