package main

import (
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
)

// TestSignInNeedsAPublicAddress (Phase 52): an issuer set that declares
// sign-in does not start, or reload, on a server with no public address;
// one that declares none does.
func TestSignInNeedsAPublicAddress(t *testing.T) {
	user := jwtid.Issuer{Issuer: "https://login.example.com", JWKSURL: "https://login.example.com/jwks", Audience: "pamvmcp", Delegation: jwtid.DelegationUser}
	plain, err := jwtid.New([]jwtid.Issuer{user})
	if err != nil {
		t.Fatal(err)
	}
	user.SignIn = &jwtid.SignIn{ClientID: "pamvmcp"}
	with, err := jwtid.New([]jwtid.Issuer{user})
	if err != nil {
		t.Fatal(err)
	}
	if err := signinNeedsPublicURL(with, ""); err == nil || !strings.Contains(err.Error(), "PAM_PUBLIC_URL") {
		t.Fatalf("sign-in without a public address: %v", err)
	}
	for name, err := range map[string]error{
		"sign-in with a public address": signinNeedsPublicURL(with, "https://pam.example.com"),
		"no sign-in, no public address": signinNeedsPublicURL(plain, ""),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
