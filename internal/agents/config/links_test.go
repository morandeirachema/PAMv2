package config

import (
	"strings"
	"testing"
)

// Phase 38: the card format is one of three, decision links are off by
// default, and on they need the front door, the webhook that delivers them and
// a public address that cannot leak a link in the clear off this machine.
func TestApprovalLinksConfig(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.AlertFormat != "json" || cfg.ApprovalLinks || cfg.PublicURL != "" {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	t.Setenv("PAM_ALERT_FORMAT", "discord")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_ALERT_FORMAT") {
		t.Fatalf("bad format: %v", err)
	}
	t.Setenv("PAM_ALERT_FORMAT", "Slack")
	if cfg, err := Load(); err != nil || cfg.AlertFormat != "slack" {
		t.Fatalf("slack: %v", err)
	}
	// The public address alone is the OAuth login's callback base (Phase 48):
	// allowed with links off, and held to the same rule either way.
	t.Setenv("PAM_PUBLIC_URL", "https://pam.example.com")
	if cfg, err := Load(); err != nil || cfg.ApprovalLinks || cfg.PublicURL != "https://pam.example.com" {
		t.Fatalf("public url without links: %+v %v", cfg, err)
	}
	for _, bad := range []string{"pam.example.com", "http://pam.example.com", "https://pam.example.com/?x=1"} {
		t.Setenv("PAM_PUBLIC_URL", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_PUBLIC_URL") {
			t.Fatalf("%q accepted with links off: %v", bad, err)
		}
	}
	t.Setenv("PAM_PUBLIC_URL", "https://pam.example.com")
	t.Setenv("PAM_APPROVAL_LINKS", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_ALERT_WEBHOOK_URL") {
		t.Fatalf("links without a webhook: %v", err)
	}
	t.Setenv("PAM_ALERT_WEBHOOK_URL", "https://hooks.example.com/x")
	if cfg, err := Load(); err != nil || !cfg.ApprovalLinks || cfg.PublicURL != "https://pam.example.com" {
		t.Fatalf("links on: %+v %v", cfg, err)
	}
	for _, bad := range []string{"", "pam.example.com", "ftp://pam.example.com", "https://user:pw@pam.example.com", "https://pam.example.com/?x=1", "https://pam.example.com/#f", "http://pam.example.com"} {
		t.Setenv("PAM_PUBLIC_URL", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_PUBLIC_URL") {
			t.Fatalf("%q accepted: %v", bad, err)
		}
	}
	for _, ok := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "https://pam.example.com/admin"} {
		t.Setenv("PAM_PUBLIC_URL", ok)
		if _, err := Load(); err != nil {
			t.Fatalf("%q refused: %v", ok, err)
		}
	}
	t.Setenv("PAM_PUBLIC_URL", "http://127.0.0.1:8080")
	t.Setenv("PAM_REQUIRE_HTTPS", "true")
	t.Setenv("PAM_TLS_CERT", "c.pem")
	t.Setenv("PAM_TLS_KEY", "k.pem")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_PUBLIC_URL must be https") {
		t.Fatalf("plain loopback under PAM_REQUIRE_HTTPS: %v", err)
	}
	t.Setenv("PAM_REQUIRE_HTTPS", "false")
	t.Setenv("PAM_PUBLIC_URL", "https://pam.example.com")
	t.Setenv("PAM_MCP_ADDR", "off")
	t.Setenv("PAM_POLICY_FILE", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "front door") {
		t.Fatalf("links without the front door: %v", err)
	}
}
