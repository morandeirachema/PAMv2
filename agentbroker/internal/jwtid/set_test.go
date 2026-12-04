package jwtid_test

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

// TestSET (Phase 57): which subject a SET names, the shapes it must have,
// and the event's own time.
func TestSET(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp", Signals: &jwtid.Signals{Audience: "https://receiver.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	const ev = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	at := time.Now().Add(-time.Minute).Unix()
	for name, c := range map[string]struct {
		claims  jwtidtest.SETClaims
		subject string
		ok      bool
	}{
		"iss_sub at the issuer":       {jwtidtest.SETClaims{Events: map[string]any{ev: map[string]any{"event_timestamp": at}}, SubID: map[string]any{"format": "iss_sub", "iss": is.URL, "sub": "dana"}}, "dana", true},
		"iss_sub at another issuer":   {jwtidtest.SETClaims{Events: map[string]any{ev: map[string]any{}}, SubID: map[string]any{"format": "iss_sub", "iss": "https://other.example", "sub": "dana"}}, "", true},
		"opaque":                      {jwtidtest.SETClaims{Events: map[string]any{ev: map[string]any{}}, SubID: map[string]any{"format": "opaque", "id": "u-17"}}, "u-17", true},
		"email":                       {jwtidtest.SETClaims{Events: map[string]any{ev: map[string]any{}}, SubID: map[string]any{"format": "email", "email": "dana@example.com"}}, "", true},
		"the subject in the event":    {jwtidtest.SETClaims{Events: map[string]any{ev: map[string]any{"subject": map[string]any{"format": "iss_sub", "iss": is.URL, "sub": "erin"}}}}, "erin", true},
		"no events":                   {jwtidtest.SETClaims{Events: map[string]any{}}, "", false},
		"the receiver's audience too": {jwtidtest.SETClaims{Aud: []string{"https://receiver.example", "https://another.example"}, Events: map[string]any{ev: map[string]any{}}}, "", true},
		"typed with application/":     {jwtidtest.SETClaims{Typ: "application/secevent+jwt", Events: map[string]any{ev: map[string]any{}}}, "", true},
		"a future issue time":         {jwtidtest.SETClaims{Iat: time.Now().Add(10 * time.Minute), Events: map[string]any{ev: map[string]any{}}}, "", false},
	} {
		if c.claims.Aud == nil {
			c.claims.Aud = "https://receiver.example"
		}
		set, err := v.VerifySET(context.Background(), is.SET(t, c.claims), "https://default.example")
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", name, err)
		}
		if err == nil && set.Subject != c.subject {
			t.Fatalf("%s: subject %q, want %q", name, set.Subject, c.subject)
		}
	}
	set, err := v.VerifySET(context.Background(), is.SET(t, jwtidtest.SETClaims{Aud: "https://receiver.example", Events: map[string]any{ev: map[string]any{"event_timestamp": at}}}), "")
	if err != nil || set.EventTime(ev).Unix() != at {
		t.Fatalf("the event's time: %v %v", set, err)
	}
	// The issuer's own audience wins over the receiver's default.
	if _, err := v.VerifySET(context.Background(), is.SET(t, jwtidtest.SETClaims{Aud: "https://default.example", Events: map[string]any{ev: map[string]any{}}}), "https://default.example"); err == nil {
		t.Fatal("a SET for the default audience was taken where the issuer names its own")
	}
}
