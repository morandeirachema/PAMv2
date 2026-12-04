package dpop_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/dpop"
	"github.com/morandeirachema/pamv2/agentbroker/internal/dpop/dpoptest"
)

const (
	door = "https://pam.example.com/mcp"
	cred = "pamk_0123456789abcdef0123456789abcdef"
)

// TestVerify: a proof is accepted when it is what RFC 9449 says a proof is,
// and names the key that signed it; each thing it is held to refuses it when
// it is off, and a proof for one credential is none for another.
func TestVerify(t *testing.T) {
	now := time.Now()
	for _, key := range []*dpoptest.Key{dpoptest.New(t), dpoptest.NewEd(t)} {
		p, err := dpop.Verify(key.Proof("POST", door, cred, dpoptest.Options{JTI: "j-1"}), "POST", door, cred, now)
		if err != nil || p.JKT != key.Thumbprint() || p.JTI != "j-1" || now.Sub(p.IssuedAt) > 2*time.Second {
			t.Fatalf("a good proof: %+v %v", p, err)
		}
		if !p.Expiry().Equal(p.IssuedAt.Add(dpop.Window + dpop.Skew)) {
			t.Fatalf("expiry %s", p.Expiry())
		}
	}
	key, other := dpoptest.New(t), dpoptest.New(t)
	// The URL is compared as a URL: query and fragment aside, case and
	// default port aside.
	for _, htu := range []string{door, door + "?x=1", door + "#frag", "HTTPS://PAM.example.com:443/mcp"} {
		if _, err := dpop.Verify(key.Proof("POST", htu, cred, dpoptest.Options{}), "POST", door, cred, now); err != nil {
			t.Errorf("a proof for %s: %v", htu, err)
		}
	}
	if _, err := dpop.Verify(key.Proof("POST", door, cred, dpoptest.Options{}), "POST", door+"?session=1", cred, now); err != nil {
		t.Errorf("a request with a query: %v", err)
	}
	for name, c := range map[string]struct {
		proof string
		why   string
	}{
		"no proof":                         {"", "no proof"},
		"not a JWS":                        {"abc.def", "not a compact JWS"},
		"another method":                   {key.Proof("GET", door, cred, dpoptest.Options{}), "made for method"},
		"another path":                     {key.Proof("POST", "https://pam.example.com/admin/mcp", cred, dpoptest.Options{}), "made for"},
		"another host":                     {key.Proof("POST", "https://other.example.com/mcp", cred, dpoptest.Options{}), "made for"},
		"another scheme":                   {key.Proof("POST", "http://pam.example.com/mcp", cred, dpoptest.Options{}), "made for"},
		"another port":                     {key.Proof("POST", "https://pam.example.com:8443/mcp", cred, dpoptest.Options{}), "made for"},
		"a path that only starts the same": {key.Proof("POST", door+"/x", cred, dpoptest.Options{}), "made for"},
		"another credential":               {key.Proof("POST", door, "pamk_another", dpoptest.Options{}), "ath"},
		"no ath":                           {key.Proof("POST", door, cred, dpoptest.Options{NoATH: true}), "ath"},
		"too old":                          {key.Proof("POST", door, cred, dpoptest.Options{At: now.Add(-dpop.Window - 2*time.Second)}), "outside the window"},
		"from the future":                  {key.Proof("POST", door, cred, dpoptest.Options{At: now.Add(dpop.Skew + 2*time.Second)}), "outside the window"},
		"no iat":                           {key.Proof("POST", door, cred, dpoptest.Options{Claims: map[string]any{"iat": nil}}), "no iat"},
		"no jti":                           {key.Proof("POST", door, cred, dpoptest.Options{Claims: map[string]any{"jti": nil}}), "jti"},
		"a jti too long to keep":           {key.Proof("POST", door, cred, dpoptest.Options{JTI: strings.Repeat("j", 129)}), "jti"},
		"typed as an access token":         {key.Proof("POST", door, cred, dpoptest.Options{Typ: "at+jwt"}), "typ"},
		"untyped":                          {key.Proof("POST", door, cred, dpoptest.Options{Header: map[string]any{"typ": nil}}), "typ"},
		"signed by another key":            {key.Proof("POST", door, cred, dpoptest.Options{SignWith: other}), "signature"},
		"alg none":                         {key.Proof("POST", door, cred, dpoptest.Options{Header: map[string]any{"alg": "none"}}), "signature"},
		"a symmetric alg":                  {key.Proof("POST", door, cred, dpoptest.Options{Header: map[string]any{"alg": "HS256"}}), "signature"},
		"no key in the header":             {key.Proof("POST", door, cred, dpoptest.Options{Header: map[string]any{"jwk": nil}}), "no key"},
		"a private key in the header":      {key.Proof("POST", door, cred, dpoptest.Options{Header: map[string]any{"jwk": withD(key)}}), "private key material"},
		"a symmetric key in the header":    {key.Proof("POST", door, cred, dpoptest.Options{Header: map[string]any{"jwk": map[string]any{"kty": "oct", "k": "c2VjcmV0"}}}), "private key material"},
		"an extension it requires":         {key.Proof("POST", door, cred, dpoptest.Options{Header: map[string]any{"crit": []string{"x"}}}), "crit"},
		"too long":                         {key.Proof("POST", door, cred, dpoptest.Options{Claims: map[string]any{"pad": strings.Repeat("x", 9000)}}), "too long"},
	} {
		_, err := dpop.Verify(c.proof, "POST", door, cred, now)
		if !errors.Is(err, dpop.ErrInvalid) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, c.why)
		}
	}
	// At the edges of the window a proof still passes.
	for _, at := range []time.Time{now.Add(-dpop.Window + 2*time.Second), now.Add(dpop.Skew - 2*time.Second)} {
		if _, err := dpop.Verify(key.Proof("POST", door, cred, dpoptest.Options{At: at}), "POST", door, cred, now); err != nil {
			t.Errorf("a proof made at %s: %v", at.Sub(now), err)
		}
	}
	if dpop.Hash(cred) == dpop.Hash(cred+"x") || len(dpop.Hash(cred)) != 43 {
		t.Fatal("Hash")
	}
}

func withD(k *dpoptest.Key) map[string]any {
	jwk := k.JWK()
	jwk["d"] = "c2VjcmV0"
	return jwk
}
