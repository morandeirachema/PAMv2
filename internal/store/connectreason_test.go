package store

import (
	"errors"
	"strings"
	"testing"
)

// TestCleanConnectReason covers what counts as a justification and how it is
// recorded.
func TestCleanConnectReason(t *testing.T) {
	good := map[string]string{
		"CHG-4411 patching":                    "CHG-4411 patching",
		"  restart   the\tbilling  service \n": "restart the billing service",
		"ticket 1":                             "ticket 1",
		"red\x1b[31m alert on db-01":           "red[31m alert on db-01",
		"reinicio del servicio de facturación": "reinicio del servicio de facturación",
	}
	for in, want := range good {
		got, err := CleanConnectReason(in)
		if err != nil || got != want {
			t.Errorf("CleanConnectReason(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", "x", "fix it", "a  b  c", "\x00\x01\x02\x03\x04\x05\x06\x07\x08", strings.Repeat("a", ConnectReasonMax+1)} {
		if got, err := CleanConnectReason(bad); !errors.Is(err, ErrConnectReason) {
			t.Errorf("CleanConnectReason(%q) = %q, %v; want ErrConnectReason", bad, got, err)
		}
	}
	// Characters, not bytes: eight accented letters are eight characters.
	if _, err := CleanConnectReason("ñññññññññ"[:16]); err != nil {
		t.Errorf("eight two-byte characters were refused: %v", err)
	}
}

// TestEffectiveConnectReason: either the deployment or the target is enough,
// and a target cannot switch off what the deployment requires.
func TestEffectiveConnectReason(t *testing.T) {
	plain, flagged := &Target{}, &Target{RequireReason: true}
	cases := []struct {
		t      *Target
		global bool
		want   bool
	}{{plain, false, false}, {flagged, false, true}, {plain, true, true}, {flagged, true, true}, {nil, false, false}, {nil, true, true}}
	for _, c := range cases {
		if got := EffectiveConnectReason(c.t, c.global); got != c.want {
			t.Errorf("EffectiveConnectReason(%+v, %v) = %v, want %v", c.t, c.global, got, c.want)
		}
	}
}
