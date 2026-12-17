package k8s_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/k8s/k8stest"
)

// PAMv2's Phase 31: a pod is named <namespace>/<pod>[/<container>], each part
// by its own rule, so nothing a person types can add a path segment.
func TestParsePodRef(t *testing.T) {
	for in, want := range map[string]k8s.PodRef{
		"payments/web-0":     {Namespace: "payments", Pod: "web-0"},
		"payments/web-0/app": {Namespace: "payments", Pod: "web-0", Container: "app"},
		"a/b.c-d/e":          {Namespace: "a", Pod: "b.c-d", Container: "e"},
	} {
		got, err := k8s.ParsePodRef(in)
		if err != nil || got != want || got.String() != in {
			t.Fatalf("ParsePodRef(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "web-0", "payments/", "/web-0", "payments/web-0/", "a/b/c/d", "Payments/web-0",
		"payments/../secrets", "payments/web 0", "payments/web-0/App", "payments/web%2F0", "kube_system/x",
		"payments/" + strings.Repeat("a", 254)} {
		if _, err := k8s.ParsePodRef(bad); err == nil {
			t.Fatalf("ParsePodRef(%q) was accepted", bad)
		}
	}
	// A pod login may name its minting credential after an @ (the first one:
	// a pod never holds one).
	for in, want := range map[string]string{"payments/web-0": "", "payments/web-0@pamv2-exec-minter": "pamv2-exec-minter",
		"payments/web-0/app@a@b": "a@b"} {
		if _, minter, err := k8s.ParsePodLogin(in); err != nil || minter != want {
			t.Fatalf("ParsePodLogin(%q) = %q, %v; want %q", in, minter, err, want)
		}
	}
	for _, bad := range []string{"payments/web-0@", "@minter", "web-0@minter", "payments/../x@m"} {
		if _, _, err := k8s.ParsePodLogin(bad); err == nil {
			t.Fatalf("ParsePodLogin(%q) was accepted", bad)
		}
	}
	if got := k8s.ExecCommand(k8s.PodRef{Namespace: "payments", Pod: "web-0", Container: "app"}, true, "/bin/sh"); got != "kubectl exec -it web-0 -c app -n payments -- /bin/sh" {
		t.Fatalf("shell command = %q", got)
	}
	if got := k8s.ExecCommand(k8s.PodRef{Namespace: "payments", Pod: "web-0"}, false, "ls /"); got != "kubectl exec -i web-0 -n payments -- ls /" {
		t.Fatalf("exec command = %q", got)
	}
}

// boundSession is what the SSH gateway does at the start of a session: as the
// minting bearer, make a Secret for the session and a token bound to it, for
// the service account the session runs as.
func boundSession(t *testing.T, srv *k8stest.Server) (minter *k8s.Client, name, uid string, m k8s.Minted) {
	t.Helper()
	srv.AllowMinting("minter", "pamv2-exec/pamv2-exec")
	srv.AllowBinding("minter", "pamv2-exec")
	srv.AllowExec("pamv2-exec/pamv2-exec")
	srv.AddPod("payments", "web-0", "web", nil, "")
	minter, err := k8s.New(srv.Config(k8s.StaticToken("minter")))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	name = "pamv2-session-0123456789abcdef"
	uid, err = minter.CreateBindingSecret(ctx, "pamv2-exec", name, "0123456789abcdef", map[string]string{"pamv2.io/actor": "dana"})
	if err != nil {
		t.Fatal(err)
	}
	m, err = minter.RequestBoundToken(ctx, "pamv2-exec", "pamv2-exec", k8s.MinTokenSeconds, k8s.BoundObject{Kind: "Secret", Name: name, UID: uid})
	if err != nil {
		t.Fatal(err)
	}
	return minter, name, uid, m
}

func execClient(t *testing.T, srv *k8stest.Server, tok string) *k8s.Client {
	t.Helper()
	c, err := k8s.New(srv.Config(k8s.StaticToken(tok)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A session's token is bound to a Secret made for it: it opens pods/exec
// while the Secret is there and is refused the moment it is deleted, ten
// minutes of expiry notwithstanding. The Secret holds no data and says what
// it is for; a second delete is not an error, and one of a Secret made again
// under the name (another uid) does not touch it.
func TestABoundTokenEndsWithItsSecret(t *testing.T) {
	srv := k8stest.New(t, "vaulted")
	minter, name, uid, m := boundSession(t, srv)
	secs := srv.Secrets()
	if len(secs) != 1 || secs[0].Type != "Opaque" || secs[0].HasData || secs[0].Labels[k8s.SessionSecretLabel] != "0123456789abcdef" ||
		secs[0].Labels[k8s.ManagedByLabel] != k8s.ManagedByValue || secs[0].Annotations["pamv2.io/actor"] != "dana" {
		t.Fatalf("the binding secret = %+v", secs)
	}
	minted := srv.Minted()
	if len(minted) != 1 || minted[0].BoundSecret != "pamv2-exec/"+name || minted[0].Seconds != k8s.MinTokenSeconds {
		t.Fatalf("minted = %+v", minted)
	}
	if time.Until(m.ExpiresAt) < 9*time.Minute || !srv.TokenValid(m.Token) {
		t.Fatalf("the token expires %v, valid %v", m.ExpiresAt, srv.TokenValid(m.Token))
	}
	stream, err := execClient(t, srv, m.Token).ExecPod(context.Background(), k8s.ExecOptions{
		Pod: k8s.PodRef{Namespace: "payments", Pod: "web-0"}, Command: []string{"/bin/sh", "-c", "id"}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, stream.Stderr()) }()
	out, _ := io.ReadAll(stream.Stdout())
	if code, err := stream.Wait(); err != nil || code != 0 || string(out) != "ran:id\n" {
		t.Fatalf("exec: %q %d %v", out, code, err)
	}

	if err := minter.DeleteSecret(context.Background(), "pamv2-exec", name, "another-uid"); err == nil || len(srv.Secrets()) != 1 {
		t.Fatal("a delete under another uid touched the secret")
	}
	if err := minter.DeleteSecret(context.Background(), "pamv2-exec", name, uid); err != nil {
		t.Fatal(err)
	}
	if srv.TokenValid(m.Token) {
		t.Fatal("the token outlived its secret")
	}
	_, err = execClient(t, srv, m.Token).ExecPod(context.Background(), k8s.ExecOptions{
		Pod: k8s.PodRef{Namespace: "payments", Pod: "web-0"}, Command: []string{"/bin/sh", "-c", "id"}})
	var st *k8s.StatusError
	if !errors.As(err, &st) || st.Code != http.StatusUnauthorized {
		t.Fatalf("exec on a token whose secret is gone: %v", err)
	}
	if err := minter.DeleteSecret(context.Background(), "pamv2-exec", name, uid); err != nil {
		t.Fatalf("a second delete: %v", err)
	}
	// A token is bound only to an object that exists, by its uid.
	if _, err := minter.RequestBoundToken(context.Background(), "pamv2-exec", "pamv2-exec", 600, k8s.BoundObject{Kind: "Secret", Name: name, UID: uid}); err == nil {
		t.Fatal("a token was bound to a deleted secret")
	}
	if _, err := minter.RequestBoundToken(context.Background(), "pamv2-exec", "pamv2-exec", 600, k8s.BoundObject{Kind: "Pod", Name: "web-0", UID: "x"}); err == nil {
		t.Fatal("RequestBoundToken took a kind it does not bind to")
	}
}

// The exec stream, both ways: a command's stdout and stderr apart and its
// exit code; a terminal's one stream, its size, what is typed and the code
// the shell exits with; stdin closed alone on v5, so a command reading it
// finishes; and v4, where it cannot be.
func TestExecStream(t *testing.T) {
	srv := k8stest.New(t, "vaulted")
	_, _, _, m := boundSession(t, srv)
	c := execClient(t, srv, m.Token)
	pod := k8s.PodRef{Namespace: "payments", Pod: "web-0", Container: "app"}
	ctx := context.Background()

	run := func(cmd string) (string, string, int, error) {
		s, err := c.ExecPod(ctx, k8s.ExecOptions{Pod: pod, Command: []string{"/bin/sh", "-c", cmd}})
		if err != nil {
			t.Fatal(err)
		}
		errc := make(chan string)
		go func() { b, _ := io.ReadAll(s.Stderr()); errc <- string(b) }()
		out, _ := io.ReadAll(s.Stdout())
		e := <-errc
		code, werr := s.Wait()
		return string(out), e, code, werr
	}
	if out, e, code, err := run("ls /"); out != "ran:ls /\n" || e != "err:ls /\n" || code != 0 || err != nil {
		t.Fatalf("ls: %q %q %d %v", out, e, code, err)
	}
	if _, _, code, err := run("exit 3"); code != 3 || err != nil {
		t.Fatalf("exit 3: %d %v", code, err)
	}

	s, err := c.ExecPod(ctx, k8s.ExecOptions{Pod: pod, Command: k8s.DefaultShell, TTY: true})
	if err != nil {
		t.Fatal(err)
	}
	if s.Protocol() != k8s.StreamProtocolV5 {
		t.Fatalf("protocol %q", s.Protocol())
	}
	if b, _ := io.ReadAll(s.Stderr()); len(b) != 0 {
		t.Fatal("a terminal has a stderr")
	}
	_ = s.Resize(120, 40)
	_, _ = s.Write([]byte("hostname\r"))
	_, _ = s.Write([]byte("exit 7\r"))
	out, _ := io.ReadAll(s.Stdout())
	if code, err := s.Wait(); code != 7 || err != nil || string(out) != "$ ran:hostname\r\n$ " {
		t.Fatalf("shell: %q %d %v", out, code, err)
	}
	execs := srv.Execs()
	last := execs[len(execs)-1]
	if !last.TTY || last.Container != "app" || !slices.Equal(last.Command, []string{"/bin/sh"}) || len(last.Resizes) != 1 ||
		last.Resizes[0] != [2]int{120, 40} || last.ServiceAccount != "pamv2-exec/pamv2-exec" || last.Bearer != m.Token {
		t.Fatalf("the exec the cluster saw: %+v", last)
	}

	s, err = c.ExecPod(ctx, k8s.ExecOptions{Pod: pod, Command: []string{"/bin/sh", "-c", "cat"}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.Write([]byte("piped input"))
	if err := s.CloseStdin(); err != nil {
		t.Fatal(err)
	}
	out, _ = io.ReadAll(s.Stdout())
	if code, err := s.Wait(); code != 0 || err != nil || string(out) != "piped input" {
		t.Fatalf("cat: %q %d %v", out, code, err)
	}

	srv.SetExecProtocols(k8s.StreamProtocolV4)
	s, err = c.ExecPod(ctx, k8s.ExecOptions{Pod: pod, Command: []string{"/bin/sh", "-c", "uptime"}})
	if err != nil {
		t.Fatal(err)
	}
	if s.Protocol() != k8s.StreamProtocolV4 || s.CloseStdin() != nil {
		t.Fatalf("v4: %q", s.Protocol())
	}
	go func() { _, _ = io.Copy(io.Discard, s.Stderr()) }()
	out, _ = io.ReadAll(s.Stdout())
	if code, err := s.Wait(); code != 0 || err != nil || string(out) != "ran:uptime\n" {
		t.Fatalf("v4 exec: %q %d %v", out, code, err)
	}
}

// Close ends a stream that would not end by itself, and its Wait says it
// ended without a status. A refusal before the upgrade is the API server's
// answer: the vaulted bearer (no exec right) 403, a pod that is not there
// 404, an expired token 401.
func TestExecEndsAndRefusals(t *testing.T) {
	srv := k8stest.New(t, "vaulted")
	_, _, _, m := boundSession(t, srv)
	pod := k8s.PodRef{Namespace: "payments", Pod: "web-0"}
	ctx := context.Background()

	s, err := execClient(t, srv, m.Token).ExecPod(ctx, k8s.ExecOptions{Pod: pod, Command: []string{"/bin/sh", "-c", "sleep"}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(50 * time.Millisecond); _ = s.Close() }()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the stream")
	}
	if _, err := s.Wait(); err == nil {
		t.Fatal("a closed stream reported a status")
	}

	refused := func(c *k8s.Client, pod k8s.PodRef, code int) {
		t.Helper()
		_, err := c.ExecPod(ctx, k8s.ExecOptions{Pod: pod, Command: k8s.DefaultShell, TTY: true})
		var st *k8s.StatusError
		if !errors.As(err, &st) || st.Code != code {
			t.Fatalf("want %d, got %v", code, err)
		}
	}
	refused(execClient(t, srv, "vaulted"), pod, http.StatusForbidden)
	refused(execClient(t, srv, m.Token), k8s.PodRef{Namespace: "payments", Pod: "gone"}, http.StatusNotFound)
	srv.SetNow(func() time.Time { return time.Now().Add(11 * time.Minute) })
	refused(execClient(t, srv, m.Token), pod, http.StatusUnauthorized)

	if _, err := execClient(t, srv, m.Token).ExecPod(ctx, k8s.ExecOptions{Pod: k8s.PodRef{Namespace: "payments", Pod: "../x"}, Command: k8s.DefaultShell}); err == nil {
		t.Fatal("an exec on a bent pod name was sent")
	}
	if _, err := execClient(t, srv, m.Token).ExecPod(ctx, k8s.ExecOptions{Pod: pod}); err == nil {
		t.Fatal("an exec with no command was sent")
	}
}
