package jwtid_test

import (
	"os"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

// TestACAOnlyWhereSomethingIsFetched (gap G66): a ca_file is read for an
// issuer PAMvMCP fetches from (a jwks_url, a sign-in) and refused there when
// it cannot be; an issuer whose keys are a file fetches nothing, and loads
// whatever ca_file it names, as it did before Phase 52.
func TestACAOnlyWhereSomethingIsFetched(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	f := t.TempDir() + "/jwks.json"
	if err := os.WriteFile(f, is.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	const missing = "/nonexistent/ca.pem"
	if _, err := jwtid.New([]jwtid.Issuer{{Issuer: "https://files.example", JWKSFile: f, CAFile: missing, Audience: "pamvmcp"}}); err != nil {
		t.Fatalf("keys from a file, a ca_file never used: %v", err)
	}
	for name, iss := range map[string]jwtid.Issuer{
		"keys fetched": {Issuer: "https://urls.example", JWKSURL: "https://urls.example/jwks", CAFile: missing, Audience: "pamvmcp"},
		"a sign-in":    {Issuer: "https://login.example", JWKSFile: f, CAFile: missing, Audience: "pamvmcp", Delegation: jwtid.DelegationUser, SignIn: &jwtid.SignIn{ClientID: "pamvmcp"}},
	} {
		if _, err := jwtid.New([]jwtid.Issuer{iss}); err == nil || !strings.Contains(err.Error(), "ca_file") {
			t.Errorf("%s with an unreadable ca_file: %v", name, err)
		}
	}
}
