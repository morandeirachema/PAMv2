package k8s_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s/k8stest"
)

func writeToken(t *testing.T, path, tok string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Listing pages through `continue`, sends the selector, presents the bearer
// read from the token file, and picks up a rotated token on the next request.
func TestListPodsPagingAndTokenRotation(t *testing.T) {
	srv := k8stest.New(t, "tok-1")
	srv.SetPageSize(2)
	for i, sa := range []string{"a", "b", "c", "d", "e"} {
		srv.AddPod("agents", "pod-"+sa, sa, map[string]string{"pamvmcp.io/agent": sa, "pod-template-hash": "abc"}, []string{"ReplicaSet/" + sa + "-abc", "StatefulSet/st", "", "Job/j", "ReplicaSet/odd"}[i])
	}
	srv.AddPod("agents", "plain", "x", map[string]string{"app": "x"}, "")
	tf := filepath.Join(t.TempDir(), "token")
	writeToken(t, tf, "tok-1")
	c, err := k8s.New(srv.Config(k8s.FileToken(tf)))
	if err != nil {
		t.Fatal(err)
	}
	pods, err := c.ListPods(context.Background(), "", "pamvmcp.io/agent")
	if err != nil {
		t.Fatal(err)
	}
	if len(pods) != 5 {
		t.Fatalf("want 5 labelled pods across 3 pages, got %d: %+v", len(pods), pods)
	}
	want := []string{"Deployment/a", "StatefulSet/st", "Pod/pod-c", "Job/j", "ReplicaSet/odd"}
	for i, p := range pods {
		if p.Workload != want[i] || p.ServiceAccount == "" || p.Namespace != "agents" {
			t.Fatalf("pod %d: %+v (want workload %s)", i, p, want[i])
		}
	}
	reqs := srv.Requests()
	if len(reqs) != 3 {
		t.Fatalf("want 3 page requests, got %d", len(reqs))
	}
	for _, r := range reqs {
		if r.Auth != "Bearer tok-1" || !strings.Contains(r.Query, "labelSelector=pamvmcp.io%2Fagent") || r.Path != "/api/v1/pods" {
			t.Fatalf("request: %+v", r)
		}
	}
	if !strings.Contains(reqs[1].Query, "continue=2") || !strings.Contains(reqs[2].Query, "continue=4") {
		t.Fatalf("paging: %+v", reqs)
	}

	// The token on disk rotates; the next request presents the new one, and
	// the old one is now refused by the server.
	srv.SetToken("tok-2")
	writeToken(t, tf, "tok-2")
	if _, err := c.ListPods(context.Background(), "agents", "pamvmcp.io/agent"); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	last := srv.Requests()[len(srv.Requests())-1]
	if last.Auth != "Bearer tok-2" || last.Path != "/api/v1/namespaces/agents/pods" {
		t.Fatalf("after rotation: %+v", last)
	}

	// A 401 is a StatusError carrying the API server's reason.
	srv.SetToken("tok-3")
	_, err = c.ListPods(context.Background(), "", "pamvmcp.io/agent")
	var se *k8s.StatusError
	if !errors.As(err, &se) || se.Code != 401 || se.Reason != "Unauthorized" {
		t.Fatalf("401: %v", err)
	}
	if strings.Contains(err.Error(), "tok-2") {
		t.Fatal("the bearer leaked into an error")
	}
	// A namespace that could change the path is refused before any request.
	n := len(srv.Requests())
	if _, err := c.ListPods(context.Background(), "../kube-system", ""); err == nil || len(srv.Requests()) != n {
		t.Fatalf("bad namespace: %v", err)
	}
}

// A redirect is never followed (the bearer stays with the API server), a body
// over the bound is an error rather than a half-read list, an untrusted
// certificate is refused, and a hung server times out.
func TestClientBounds(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
	}))
	defer other.Close()
	var mode atomic.Value
	mode.Store("redirect")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case "redirect":
			http.Redirect(w, r, other.URL+"/api/v1/pods", http.StatusTemporaryRedirect)
		case "huge":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[` + strings.Repeat(`{"metadata":{"name":"x"}},`, 20000) + `{}]}`))
		case "slow":
			time.Sleep(500 * time.Millisecond)
		}
	}))
	defer srv.Close()
	ca := k8stest.PEM(srv.Certificate())
	c, err := k8s.New(k8s.Config{URL: srv.URL, CA: ca, Token: k8s.StaticToken("t"), MaxBytes: 64 << 10, Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListPods(context.Background(), "", ""); !errors.Is(err, k8s.ErrRedirect) || elsewhere.Load() != 0 {
		t.Fatalf("redirect: %v (other origin saw %d requests)", err, elsewhere.Load())
	}
	mode.Store("huge")
	if _, err := c.ListPods(context.Background(), "", ""); !errors.Is(err, k8s.ErrTooLarge) {
		t.Fatalf("huge body: %v", err)
	}
	mode.Store("slow")
	if _, err := c.ListPods(context.Background(), "", ""); err == nil {
		t.Fatal("a hung server did not time out")
	}
	// The system roots do not know a test CA.
	c2, _ := k8s.New(k8s.Config{URL: srv.URL, Token: k8s.StaticToken("t")})
	if _, err := c2.ListPods(context.Background(), "", ""); err == nil {
		t.Fatal("an untrusted certificate was accepted")
	}
}

func TestConfigValidation(t *testing.T) {
	tok := k8s.StaticToken("t")
	for _, u := range []string{"http://api:6443", "https://", "https://u:p@api", "https://api/path", "https://api?x=1", "ftp://api"} {
		if _, err := k8s.New(k8s.Config{URL: u, Token: tok}); err == nil {
			t.Fatalf("%s accepted", u)
		}
	}
	if _, err := k8s.New(k8s.Config{URL: "https://api:6443", Token: tok, CA: []byte("not pem")}); err == nil {
		t.Fatal("a CA bundle with no certificate was accepted")
	}
	if _, err := k8s.New(k8s.Config{URL: "https://api:6443"}); err == nil {
		t.Fatal("no token source accepted")
	}
	dir := t.TempDir()
	if _, err := k8s.FileToken(filepath.Join(dir, "missing"))(); err == nil {
		t.Fatal("a missing token file read")
	}
	writeToken(t, filepath.Join(dir, "two"), "a b")
	if _, err := k8s.FileToken(filepath.Join(dir, "two"))(); err == nil {
		t.Fatal("a token with a space read")
	}

	// In-cluster: the env names the API server, the mount holds CA and token.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := k8s.InClusterAt(dir); err == nil {
		t.Fatal("in-cluster outside a pod")
	}
	srv := k8stest.New(t, "mounted")
	_ = os.WriteFile(filepath.Join(dir, "ca.crt"), srv.CA(), 0o600)
	writeToken(t, filepath.Join(dir, "token"), "mounted")
	t.Setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	cfg, err := k8s.InClusterAt(dir)
	if err != nil || cfg.URL != "https://[fd00::1]:443" {
		t.Fatalf("in-cluster: %+v %v", cfg, err)
	}
	if tok, err := cfg.Token(); err != nil || tok != "mounted" {
		t.Fatalf("in-cluster token: %q %v", tok, err)
	}
}

func TestServiceAccountSubject(t *testing.T) {
	sub := k8s.ServiceAccountSubject("agents", "deployer")
	if sub != "system:serviceaccount:agents:deployer" {
		t.Fatal(sub)
	}
	if ns, sa, ok := k8s.ParseServiceAccountSubject(sub); !ok || ns != "agents" || sa != "deployer" {
		t.Fatal(ns, sa, ok)
	}
	for _, bad := range []string{"spiffe://x/y", "system:serviceaccount:agents", "system:serviceaccount:Agents:x", "system:serviceaccount:a:b:c"} {
		if _, _, ok := k8s.ParseServiceAccountSubject(bad); ok {
			t.Fatalf("%q parsed", bad)
		}
	}
	if k8s.Path("api", "v1", "namespaces", "a/b", "pods") != "/api/v1/namespaces/a%2Fb/pods" {
		t.Fatal(k8s.Path("api", "v1", "namespaces", "a/b", "pods"))
	}
}
