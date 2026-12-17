package rotationnotice

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
)

// TestWhatAnAddressMustPass: https, a host the operator named, no credentials
// and no fragment; and the list reads hosts with and without a port.
func TestWhatAnAddressMustPass(t *testing.T) {
	hosts := ParseHosts(" Hooks.Corp.Example , ci.corp.example:8443,, ")
	for raw, ok := range map[string]bool{
		"https://hooks.corp.example/rotated":                      true,
		"https://HOOKS.corp.example:9443/rotated":                 true, // a host named alone is any port
		"https://ci.corp.example:8443/hook":                       true,
		"https://ci.corp.example/hook":                            false, // named with a port: that port
		"https://ci.corp.example:443/hook":                        false,
		"http://hooks.corp.example/rotated":                       false,
		"https://user:pw@hooks.corp.example/rotated":              false,
		"https://hooks.corp.example/rotated#frag":                 false,
		"https://hooks.corp.example/rotated?token=s3cret":         false, // FO: a token there stands in the trail
		"https://hooks.corp.example/rotated?":                     false,
		"https://evil.example/rotated":                            false,
		"https://hooks.corp.example.evil.example/":                false,
		"https://169.254.169.254/latest/meta-data":                false,
		"https://localhost/":                                      false,
		"hooks.corp.example/rotated":                              false,
		"":                                                        false,
		"https://hooks.corp.example/" + strings.Repeat("a", 2100): false,
	} {
		if _, err := CheckURL(raw, hosts); (err == nil) != ok {
			t.Errorf("%q: allowed %v, want %v (%v)", raw, err == nil, ok, err)
		}
	}
	if _, err := CheckURL("https://hooks.corp.example/", Hosts{}); err == nil {
		t.Error("with no host named, an address passed")
	}
	if got := []time.Duration{Backoff(0), Backoff(1), Backoff(2), Backoff(5), Backoff(7), Backoff(8), Backoff(40)}; got[0] != time.Minute || got[1] != time.Minute ||
		got[2] != 2*time.Minute || got[3] != 16*time.Minute || got[4] != 64*time.Minute || got[5] != time.Hour || got[6] != time.Hour {
		t.Errorf("the waits: %v", got)
	}
}

// TestANoticeIsSignedAndSent: a receiver verifies the notice with the secret
// it shares, as it verifies an alert; a certificate nobody vouched for, a
// redirect, an answer that is not 2xx and a host the operator took off the
// list are each a failure, and none sends the notice elsewhere.
func TestANoticeIsSignedAndSent(t *testing.T) {
	secret := []byte("the-secret-the-receiver-shares")
	var got Body
	var sig string
	var raw []byte
	status := http.StatusNoContent
	redirectTo := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusTemporaryRedirect)
			return
		}
		raw, _ = io.ReadAll(r.Body)
		sig = r.Header.Get(alert.SignatureHeader)
		_ = json.Unmarshal(raw, &got)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "what the receiver says is not read")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	hosts := ParseHosts(u.Host)
	s := NewSender(hosts, roots, 5*time.Second)
	if !s.Enabled() || (&Sender{}).Enabled() {
		t.Fatal("a sender is enabled by the hosts it was given")
	}
	at := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	b := Body{NoticeID: 12, CredentialID: 7, TargetID: 3, Target: "db-01", Account: "svc-db", RotatedAt: at, Cause: "schedule", Attempt: 1}
	ctx := context.Background()
	if err := s.Send(ctx, srv.URL+"/rotated", secret, b); err != nil {
		t.Fatalf("a notice to a receiver that answers 204: %v", err)
	}
	if got.Type != Type || got.NoticeID != 12 || got.Target != "db-01" || got.Account != "svc-db" || got.Cause != "schedule" || !got.RotatedAt.Equal(at) || got.Attempt != 1 {
		t.Fatalf("the notice as received: %+v", got)
	}
	if sig == "" || sig != alert.Sign(secret, raw) || sig == alert.Sign([]byte("another secret"), raw) {
		t.Fatalf("the signature %q does not verify with the shared secret over the body received", sig)
	}
	for _, word := range []string{"secret", "password", "v2:"} {
		if strings.Contains(strings.ToLower(string(raw)), word) {
			t.Fatalf("the notice holds %q: %s", word, raw)
		}
	}

	status = http.StatusInternalServerError
	if err := s.Send(ctx, srv.URL+"/rotated", secret, b); err == nil || !strings.Contains(err.Error(), "500") || strings.Contains(err.Error(), "not read") {
		t.Fatalf("a receiver that answers 500: %v", err)
	}
	status = http.StatusNoContent
	// A redirect is not followed, wherever it points.
	elsewhere := 0
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	redirectTo = other.URL + "/taken"
	if err := s.Send(ctx, srv.URL+"/rotated", secret, b); err == nil || elsewhere != 0 {
		t.Fatalf("a redirect: %v, and the other server was called %d times", err, elsewhere)
	}
	redirectTo = ""
	// A certificate nobody vouched for.
	if err := NewSender(hosts, x509.NewCertPool(), 5*time.Second).Send(ctx, srv.URL+"/rotated", secret, b); err == nil {
		t.Fatal("a receiver whose certificate verifies under no authority was sent a notice")
	}
	// The operator took the host off the list.
	if err := NewSender(ParseHosts("another.example"), roots, 5*time.Second).Send(ctx, srv.URL+"/rotated", secret, b); err == nil || !strings.Contains(err.Error(), "PAM_ROTATION_NOTICE_HOSTS") {
		t.Fatalf("a host no longer named: %v", err)
	}
}
