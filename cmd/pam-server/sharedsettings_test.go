package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/config"
)

// TestTheSharedSettingsMeanOneThing (PAMv2's Phase 7, step 2): the settings
// both programs read are config.SharedSettings, held to the two
// configurations' sources; in pam-server each takes the server's value, read
// once and trimmed, and the bootstrap key follows the server's rule.
func TestTheSharedSettingsMeanOneThing(t *testing.T) {
	// The list, held to the code.
	read := func(dir string) map[string]bool {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		names := map[string]bool{}
		re := regexp.MustCompile(`"(PAM_[A-Z0-9_]+)"`)
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f) // #nosec G304 -- the module's own sources
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllStringSubmatch(string(src), -1) {
				names[m[1]] = true
			}
		}
		return names
	}
	server, agent := read("../../internal/config"), read("../../internal/agents/config")
	var both []string
	for k := range server {
		if agent[k] {
			both = append(both, k)
		}
	}
	sort.Strings(both)
	want := append([]string(nil), config.SharedSettings...)
	sort.Strings(want)
	if !slices.Equal(both, want) {
		t.Fatalf("the settings both programs read are %v; config.SharedSettings says %v", both, want)
	}

	// One value: padded in the environment, the same trimmed value on both
	// sides; a short bootstrap key on the in-memory store is the server's to
	// allow, and the agent broker allows it too.
	clearPAMEnv(t)
	for k, v := range map[string]string{
		"PAM_POLICY_FILE":          "../../deploy/agent-broker/policy.example.yaml",
		"PAM_DATABASE_URL":         " memory\n",
		"PAM_MASTER_KEY":           " AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"PAM_API_KEY":              " short-key\n",
		"PAM_LOG_LEVEL":            " debug ",
		"PAM_LOG_FORMAT":           " text ",
		"PAM_TRUSTED_PROXY_HOPS":   " 2 ",
		"PAM_USER_TOKEN_TTL_HOURS": " 12 ",
		"PAM_DEVICE_HEADER":        " X-Client-Cert-Fingerprint ",
		"PAM_LISTEN_ADDR":          " 127.0.0.1:18080 ",
		"PAM_ALERT_WEBHOOK_SECRET": " shh-a-webhook-secret\n",
		"PAM_API_KEY_MODE":         " Always\n",
		// Behind a trusted hop (above), a forwarded certificate's header,
		// which the server reads only with a client CA (PAMv2's Phase 19).
		"PAM_CLIENT_CERT_HEADER":  " X-Client-Cert ",
		"PAM_CLIENT_CERT_PROXIES": " 10.0.0.7, 10.1.0.0/24 ",
		"PAM_CLIENT_CA_FILE":      "/etc/pam/client-ca.pem", // only named: the configuration does not read it
	} {
		t.Setenv(k, v)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("the server's configuration: %v", err)
	}
	a, err := agentBrokerConfig(cfg)
	if err != nil || a == nil {
		t.Fatalf("the agent broker's configuration: %v", err)
	}
	pairs := map[string][2]any{
		"PAM_ALERT_WEBHOOK_SECRET": {cfg.AlertWebhookSecret, a.AlertWebhookSecret},
		"PAM_API_KEY":              {cfg.APIKey, a.APIKey},
		"PAM_API_KEY_MODE":         {cfg.APIKeyMode, a.APIKeyMode},
		"PAM_AUDIT_HMAC_KEY":       {cfg.AuditHMACKey, a.AuditHMACKey},
		"PAM_CLIENT_CERT_HEADER":   {cfg.ClientCertHeader, a.ClientCertHeader},
		"PAM_CLIENT_CERT_PROXIES":  {cfg.ClientCertProxies, a.ClientCertProxies},
		"PAM_COMMAND_DENY_FILE":    {cfg.CommandDenyFile, a.CommandDenyFile},
		"PAM_DATABASE_URL":         {cfg.DatabaseURL, a.DatabaseURL},
		"PAM_DEVICE_HEADER":        {cfg.DeviceHeader, a.DeviceHeader},
		"PAM_K8S_CA_FILE":          {cfg.K8sCAFile, a.K8sCAFile},
		"PAM_LISTEN_ADDR":          {cfg.ListenAddr, a.ListenAddr},
		"PAM_LOG_FORMAT":           {cfg.LogFormat, a.LogFormat},
		"PAM_LOG_LEVEL":            {cfg.LogLevel, a.LogLevel},
		"PAM_MASTER_KEY":           {cfg.MasterKey, a.MasterKey},
		"PAM_REQUIRE_HTTPS":        {cfg.RequireHTTPS, a.RequireHTTPS},
		"PAM_SSH_KNOWN_HOSTS":      {cfg.SSHKnownHosts, a.SSHKnownHosts},
		"PAM_TLS_CERT":             {cfg.TLSCert, a.TLSCert},
		"PAM_TLS_KEY":              {cfg.TLSKey, a.TLSKey},
		"PAM_TRUSTED_PROXY_HOPS":   {cfg.TrustedProxyHops, a.TrustedProxyHops},
		"PAM_USER_TOKEN_TTL_HOURS": {cfg.UserTokenTTL, a.UserTokenTTL},
	}
	for _, name := range config.SharedSettings {
		if _, ok := pairs[name]; !ok {
			t.Errorf("%s is shared but this test does not compare it (and takeShared may not give it)", name)
		}
	}
	for name, pair := range pairs {
		if pair[0] != pair[1] {
			t.Errorf("%s: the server reads %#v, the agent broker %#v", name, pair[0], pair[1])
		}
	}
	if cfg.APIKey != "short-key" || cfg.DatabaseURL != "memory" || cfg.LogLevel != "debug" || cfg.ListenAddr != "127.0.0.1:18080" ||
		cfg.TrustedProxyHops != 2 || cfg.UserTokenTTL != 12*time.Hour || cfg.DeviceHeader != "X-Client-Cert-Fingerprint" || cfg.APIKeyMode != config.APIKeyModeAlways {
		t.Fatalf("the shared settings are not read trimmed: %+v", cfg)
	}
}
