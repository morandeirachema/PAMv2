package k8s_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s/k8stest"
)

// The selector grammar takes equality terms by the label rules and nothing
// else; names and namespaces take their RFC 1123 rule, so no argument can add
// a path segment.
func TestToolValidators(t *testing.T) {
	for _, ok := range []string{"app", "!app", "app=api", "app==api", "app!=api", "app=", "app.kubernetes.io/name=api",
		"tier=web,app!=batch,!canary", "a_b.c-d=E_f.9"} {
		if !k8s.ValidSelector(ok) {
			t.Fatalf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", "app in (a,b)", "app notin (a)", "app = api", "app=a b", "a/b/c=x", "-app=x", "app=-x", "!", "a,,b",
		"app=" + strings.Repeat("v", 64), strings.Repeat("a,", 20) + "a", "app=x;y", "UPPER.example.com/x=y", "app=%2F"} {
		if k8s.ValidSelector(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, ok := range []string{"api", "api-7d9-abc", "coredns.17a3f", strings.Repeat("a", 253)} {
		if !k8s.ValidName(ok) {
			t.Fatalf("refused name %q", ok)
		}
	}
	for _, bad := range []string{"", "a/b", "..", "../secrets", "api/exec", "API", "a..b", "a b", "a%2Fb", ".a", "a.", strings.Repeat("a", 254)} {
		if k8s.ValidName(bad) {
			t.Fatalf("accepted name %q", bad)
		}
	}
	if !k8s.ValidContainer("sidecar") || k8s.ValidContainer("side.car") || k8s.ValidContainer(strings.Repeat("c", 64)) {
		t.Fatal("container rule")
	}
	if slices.Contains(k8s.ReadableKinds(), "secrets") || k8s.Readable("secrets") || k8s.Readable("pods/exec") || k8s.Readable("nodes") {
		t.Fatal("the readable table reaches past diagnosis")
	}
	if got := k8s.RestartableKinds(); !slices.Equal(got, []string{"daemonsets", "deployments", "statefulsets"}) {
		t.Fatalf("restartable: %v", got)
	}
	for _, u := range []string{"http://h:6443", "https://h:6443/api", "https://u:p@h", "https://h?x=1", "https://h#f", "h:6443", ""} {
		if _, err := k8s.ValidateURL(u); err == nil {
			t.Fatalf("accepted %q", u)
		}
	}
	if u, err := k8s.ValidateURL("https://10.0.0.1:6443/"); err != nil || u != "https://10.0.0.1:6443" {
		t.Fatalf("%q %v", u, err)
	}
	if k8s.ValidateCA([]byte("not pem")) == nil || k8s.ValidateCA(nil) != nil {
		t.Fatal("CA rule")
	}
}

func toolServer(t *testing.T) (*k8stest.Server, *k8s.Client) {
	t.Helper()
	srv := k8stest.New(t, "tok")
	srv.AddObject("apps", "v1", "deployments", "web", map[string]any{
		"metadata": map[string]any{"name": "api", "generation": 3.0, "labels": map[string]any{"app": "api"},
			"managedFields": []any{map[string]any{"manager": "kubectl"}},
			"annotations":   map[string]any{"kubectl.kubernetes.io/last-applied-configuration": `{"big":"json"}`, "team": "web"}},
		"spec": map[string]any{"replicas": 2.0},
	})
	srv.AddObject("apps", "v1", "deployments", "web", map[string]any{"metadata": map[string]any{"name": "worker", "labels": map[string]any{"app": "worker"}}})
	srv.AddObject("", "v1", "secrets", "web", map[string]any{"metadata": map[string]any{"name": "db"}, "data": map[string]any{"password": "c2VjcmV0"}})
	srv.SetLog("web", "api-1", "", "one\ntwo\nthree\nfour\n")
	c, err := k8s.New(srv.Config(k8s.StaticToken("tok")))
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

// Each operation sends exactly the request it names, to a path built from the
// table: a GET of an object or a page, a GET of a log, one strategic-merge
// PATCH. Objects come back without managedFields or kubectl's last-applied
// copy.
func TestToolOperations(t *testing.T) {
	srv, c := toolServer(t)
	ctx := context.Background()

	obj, err := c.GetObject(ctx, "deployments", "web", "api")
	if err != nil {
		t.Fatal(err)
	}
	md := obj["metadata"].(map[string]any)
	if md["managedFields"] != nil || md["annotations"].(map[string]any)["team"] != "web" || len(md["annotations"].(map[string]any)) != 1 {
		t.Fatalf("not trimmed: %v", md)
	}
	items, more, err := c.ListObjects(ctx, "deployments", "web", "app=api", 10)
	if err != nil || len(items) != 1 || more {
		t.Fatalf("list: %v %v %v", items, more, err)
	}
	srv.SetPageSize(1)
	if items, more, err = c.ListObjects(ctx, "deployments", "web", "", 10); err != nil || len(items) != 1 || !more {
		t.Fatalf("paged list: %v %v %v", items, more, err)
	}
	logs, err := c.PodLogs(ctx, "web", "api-1", k8s.LogOptions{TailLines: 2})
	if err != nil || logs.Text != "three\nfour\n" || logs.Truncated {
		t.Fatalf("logs: %+v %v", logs, err)
	}
	r, err := c.RolloutRestart(ctx, "deployments", "web", "api", time.Date(2026, 10, 22, 9, 0, 0, 0, time.UTC), map[string]string{"pamvmcp.io/call": "c-1"})
	if err != nil || r.RestartedAt != "2026-10-22T09:00:00Z" || r.Generation != 4 {
		t.Fatalf("restart: %+v %v", r, err)
	}
	ann := srv.Object("apps", "v1", "deployments", "web", "api")["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
	if ann[k8s.RestartedAtAnnotation] != "2026-10-22T09:00:00Z" || ann["pamvmcp.io/call"] != "c-1" {
		t.Fatalf("annotations: %v", ann)
	}

	want := []struct{ method, path, query string }{
		{"GET", "/apis/apps/v1/namespaces/web/deployments/api", ""},
		{"GET", "/apis/apps/v1/namespaces/web/deployments", "labelSelector=app%3Dapi&limit=10"},
		{"GET", "/apis/apps/v1/namespaces/web/deployments", "limit=10"},
		{"GET", "/api/v1/namespaces/web/pods/api-1/log", "limitBytes=8388608&tailLines=2"},
		{"PATCH", "/apis/apps/v1/namespaces/web/deployments/api", "fieldManager=pamvmcp"},
	}
	reqs := srv.Requests()
	if len(reqs) != len(want) {
		t.Fatalf("requests: %+v", reqs)
	}
	for i, w := range want {
		if reqs[i].Method != w.method || reqs[i].Path != w.path || reqs[i].Query != w.query || reqs[i].Auth != "Bearer tok" {
			t.Fatalf("request %d: %+v, want %+v", i, reqs[i], w)
		}
	}
	patch := reqs[4]
	var body map[string]any
	if patch.ContentType != "application/strategic-merge-patch+json" || json.Unmarshal([]byte(patch.Body), &body) != nil || len(body) != 1 || body["spec"] == nil {
		t.Fatalf("patch: %+v", patch)
	}
}

// Every operation refuses what is not in its table or not a name before
// anything is sent; a body over the bound is an error, never half an object;
// a refused token is a StatusError that does not carry the token.
func TestToolRefusals(t *testing.T) {
	srv, c := toolServer(t)
	ctx := context.Background()
	for _, try := range []func() error{
		func() error { _, err := c.GetObject(ctx, "secrets", "web", "db"); return err },
		func() error { _, err := c.GetObject(ctx, "pods/exec", "web", "api"); return err },
		func() error { _, err := c.GetObject(ctx, "deployments", "web", "../../secrets/db"); return err },
		func() error { _, err := c.GetObject(ctx, "deployments", "Web", "api"); return err },
		func() error { _, _, err := c.ListObjects(ctx, "secrets", "web", "", 10); return err },
		func() error { _, _, err := c.ListObjects(ctx, "pods", "web", "a in (b)", 10); return err },
		func() error { _, _, err := c.ListObjects(ctx, "pods", "web", "", 0); return err },
		func() error { _, _, err := c.ListObjects(ctx, "pods", "web", "", k8s.MaxListLimit+1); return err },
		func() error { _, err := c.PodLogs(ctx, "web", "api-1/exec", k8s.LogOptions{TailLines: 1}); return err },
		func() error { _, err := c.PodLogs(ctx, "web", "api-1", k8s.LogOptions{TailLines: 0}); return err },
		func() error {
			_, err := c.PodLogs(ctx, "web", "api-1", k8s.LogOptions{TailLines: 1, SinceSeconds: k8s.MaxSinceSeconds + 1})
			return err
		},
		func() error {
			_, err := c.PodLogs(ctx, "web", "api-1", k8s.LogOptions{TailLines: 1, Container: "a/b"})
			return err
		},
		func() error { _, err := c.RolloutRestart(ctx, "pods", "web", "api", time.Now(), nil); return err },
		func() error {
			_, err := c.RolloutRestart(ctx, "deployments", "web", "a/b", time.Now(), nil)
			return err
		},
	} {
		if try() == nil {
			t.Fatal("refusal expected")
		}
	}
	if n := len(srv.Requests()); n != 0 {
		t.Fatalf("refused operations reached the server: %+v", srv.Requests())
	}

	big := k8stest.New(t, "tok")
	big.AddObject("", "v1", "configmaps", "web", map[string]any{"metadata": map[string]any{"name": "huge"}, "data": map[string]any{"x": strings.Repeat("y", 5000)}})
	big.SetLog("web", "noisy", "", strings.Repeat("z", 5000))
	cfg := big.Config(k8s.StaticToken("tok"))
	cfg.MaxBytes = 2048
	bc, _ := k8s.New(cfg)
	if _, err := bc.GetObject(ctx, "configmaps", "web", "huge"); !errors.Is(err, k8s.ErrTooLarge) {
		t.Fatalf("over the bound: %v", err)
	}
	if l, err := bc.PodLogs(ctx, "web", "noisy", k8s.LogOptions{TailLines: 10}); err != nil || len(l.Text) != 2048 || !l.Truncated {
		t.Fatalf("log over the bound: %d %v %v", len(l.Text), l.Truncated, err)
	}

	srv.SetToken("rotated")
	_, err := c.GetObject(ctx, "deployments", "web", "api")
	var se *k8s.StatusError
	if !errors.As(err, &se) || se.Code != 401 || strings.Contains(err.Error(), "tok") {
		t.Fatalf("refused token: %v", err)
	}
}
