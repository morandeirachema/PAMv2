package config

import (
	"strings"
	"testing"
	"time"
)

func setMinimal(t *testing.T) {
	t.Helper()
	t.Setenv("PAM_DATABASE_URL", "memory")
	t.Setenv("PAM_MASTER_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	t.Setenv("PAM_API_KEY", "0123456789abcdef0123")
	t.Setenv("PAM_POLICY_FILE", "policy.yaml")
}

func TestLoadDefaults(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":8080" || !cfg.MCPEnabled() || cfg.ApprovalTTL.Minutes() != 15 || cfg.MaxArgBytes != 16384 || cfg.AgentRatePerMin != 120 || cfg.AuthRatePerMin != 30 || cfg.ApprovalGrace.Minutes() != 5 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestMissingRequired(t *testing.T) {
	t.Setenv("PAM_DATABASE_URL", "")
	t.Setenv("PAM_MASTER_KEY", "")
	t.Setenv("PAM_API_KEY", "")
	t.Setenv("PAM_POLICY_FILE", "")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"PAM_DATABASE_URL", "PAM_MASTER_KEY", "PAM_API_KEY", "PAM_POLICY_FILE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s: %v", want, err)
		}
	}
}

func TestStrictBool(t *testing.T) {
	setMinimal(t)
	t.Setenv("PAM_REQUIRE_HTTPS", "yes")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_REQUIRE_HTTPS") {
		t.Fatalf("garbage boolean accepted: %v", err)
	}
}

func TestTLSAllOrNothing(t *testing.T) {
	setMinimal(t)
	t.Setenv("PAM_TLS_CERT", "cert.pem")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_TLS_KEY") {
		t.Fatalf("half TLS config accepted: %v", err)
	}
	t.Setenv("PAM_TLS_CERT", "")
	t.Setenv("PAM_REQUIRE_HTTPS", "true")
	if _, err := Load(); err == nil {
		t.Fatal("require-https without TLS accepted")
	}
}

func TestMCPOffNeedsNoPolicy(t *testing.T) {
	setMinimal(t)
	t.Setenv("PAM_POLICY_FILE", "")
	t.Setenv("PAM_MCP_ADDR", "off")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MCPEnabled() {
		t.Fatal("MCP should be off")
	}
}

func TestBadHMACKey(t *testing.T) {
	setMinimal(t)
	t.Setenv("PAM_AUDIT_HMAC_KEY", "dG9vc2hvcnQ=")
	if _, err := Load(); err == nil {
		t.Fatal("short HMAC key accepted")
	}
}

func TestHardeningKnobs(t *testing.T) {
	setMinimal(t)
	t.Setenv("PAM_AGENT_BUDGET_PER_DAY", "-1")
	if _, err := Load(); err == nil {
		t.Fatal("negative budget accepted")
	}
	t.Setenv("PAM_AGENT_BUDGET_PER_DAY", "500")
	t.Setenv("PAM_ALERT_WEBHOOK_URL", "ftp://x")
	if _, err := Load(); err == nil {
		t.Fatal("non-http webhook accepted")
	}
	t.Setenv("PAM_ALERT_WEBHOOK_URL", "https://hooks.example/pam")
	cfg, err := Load()
	if err != nil || cfg.AgentBudgetPerDay != 500 || cfg.AlertWebhookURL == "" {
		t.Fatalf("%+v %v", cfg, err)
	}
}

// Phase 34: the certificate validity is bounded and the source-address list
// holds only addresses and CIDRs, normalised without spaces.
func TestSSHCertKnobs(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.SSHCertTTL.Seconds() != 120 || cfg.SSHCertSource != "" {
		t.Fatalf("defaults: %v %q %v", cfg.SSHCertTTL, cfg.SSHCertSource, err)
	}
	for _, bad := range []string{"29", "3601", "0", "two"} {
		t.Setenv("PAM_SSH_CERT_TTL_SEC", bad)
		if _, err := Load(); err == nil {
			t.Fatalf("PAM_SSH_CERT_TTL_SEC=%s accepted", bad)
		}
	}
	t.Setenv("PAM_SSH_CERT_TTL_SEC", "300")
	for _, bad := range []string{"10.0.0.0/33", "pam.example.com", "10.0.0.1, *"} {
		t.Setenv("PAM_SSH_CERT_SOURCE", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_SSH_CERT_SOURCE") {
			t.Fatalf("PAM_SSH_CERT_SOURCE=%s: %v", bad, err)
		}
	}
	t.Setenv("PAM_SSH_CERT_SOURCE", " 10.0.0.0/8, 192.0.2.7 ,::1")
	cfg, err = Load()
	if err != nil || cfg.SSHCertTTL.Seconds() != 300 || cfg.SSHCertSource != "10.0.0.0/8,192.0.2.7,::1" {
		t.Fatalf("%v %q %v", cfg.SSHCertTTL, cfg.SSHCertSource, err)
	}
}

// Phase 28: the OAuth resource is an absolute http(s) URL, https under
// PAM_REQUIRE_HTTPS, needs issuers, and the authorization-server override
// needs the resource.
func TestOAuthResource(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want string // substring of the error, "" for success
	}{
		{map[string]string{"PAM_OAUTH_RESOURCE": "https://pam.example.com/mcp", "PAM_AGENT_ISSUERS_FILE": "issuers.yaml",
			"PAM_OAUTH_AUTHORIZATION_SERVERS": "https://as.example.com, https://idp.example.com"}, ""},
		{map[string]string{"PAM_OAUTH_RESOURCE": "pam.example.com/mcp", "PAM_AGENT_ISSUERS_FILE": "issuers.yaml"}, "absolute http(s) URL"},
		{map[string]string{"PAM_OAUTH_RESOURCE": "http://pam.example.com/mcp", "PAM_AGENT_ISSUERS_FILE": "issuers.yaml", "PAM_REQUIRE_HTTPS": "true"}, "must be https://"},
		{map[string]string{"PAM_OAUTH_RESOURCE": "https://pam.example.com/mcp"}, "needs PAM_AGENT_ISSUERS_FILE"},
		{map[string]string{"PAM_OAUTH_AUTHORIZATION_SERVERS": "https://as.example.com"}, "needs PAM_OAUTH_RESOURCE"},
		{map[string]string{"PAM_OAUTH_RESOURCE": "https://pam.example.com/mcp", "PAM_AGENT_ISSUERS_FILE": "issuers.yaml",
			"PAM_OAUTH_AUTHORIZATION_SERVERS": "not a url"}, "PAM_OAUTH_AUTHORIZATION_SERVERS"},
	}
	for i, c := range cases {
		t.Run(strings.Repeat("c", i+1), func(t *testing.T) {
			setMinimal(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if cfg.OAuthResource != c.env["PAM_OAUTH_RESOURCE"] || len(cfg.OAuthAuthorizationServers) != 2 || cfg.OAuthAuthorizationServers[1] != "https://idp.example.com" {
					t.Fatalf("%+v %v", cfg.OAuthResource, cfg.OAuthAuthorizationServers)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

// Phase 32: session recording is off by default, bounded to ten years, strict
// about its value, and meaningless without the front door it records.
func TestResultRetention(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.ResultRetentionDays != 0 {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	for v, want := range map[string]string{"-1": "0 (off) to 3650", "3651": "0 (off) to 3650", "seven": "PAM_RESULT_RETENTION_DAYS"} {
		t.Setenv("PAM_RESULT_RETENTION_DAYS", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: %v", v, err)
		}
	}
	t.Setenv("PAM_RESULT_RETENTION_DAYS", "30")
	if cfg, err := Load(); err != nil || cfg.ResultRetentionDays != 30 {
		t.Fatalf("30: %+v %v", cfg, err)
	}
	t.Setenv("PAM_MCP_ADDR", "off")
	t.Setenv("PAM_POLICY_FILE", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "needs the MCP front door") {
		t.Fatalf("retention without the front door: %v", err)
	}
}

// Phase 33: the http_call bounds default to 30 s and 1 MiB and refuse values
// outside their ranges, including one that would overflow into a duration.
func TestHTTPCallBounds(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.HTTPTimeout.Seconds() != 30 || cfg.HTTPMaxBytes != 1<<20 {
		t.Fatalf("defaults: %v %v %v", cfg.HTTPTimeout, cfg.HTTPMaxBytes, err)
	}
	for k, v := range map[string]string{"PAM_HTTP_TIMEOUT_SEC": "0", "PAM_HTTP_MAX_BYTES": "100"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), k) {
				t.Fatalf("%s=%s: %v", k, v, err)
			}
		})
	}
	for _, v := range []string{"601", "9223372037"} {
		t.Setenv("PAM_HTTP_TIMEOUT_SEC", v)
		if _, err := Load(); err == nil {
			t.Fatalf("PAM_HTTP_TIMEOUT_SEC=%s accepted", v)
		}
	}
	t.Setenv("PAM_HTTP_TIMEOUT_SEC", "5")
	t.Setenv("PAM_HTTP_MAX_BYTES", "4096")
	if cfg, err := Load(); err != nil || cfg.HTTPTimeout.Seconds() != 5 || cfg.HTTPMaxBytes != 4096 {
		t.Fatalf("%v %v", cfg, err)
	}
}

// Phase 40: the k8s_* tool bounds default to 15 s and 1 MiB and refuse values
// outside their ranges, including one that would overflow into a duration.
func TestK8sToolBounds(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.K8sToolTimeout.Seconds() != 15 || cfg.K8sToolMaxBytes != 1<<20 {
		t.Fatalf("defaults: %v %v %v", cfg.K8sToolTimeout, cfg.K8sToolMaxBytes, err)
	}
	for k, vals := range map[string][]string{
		"PAM_K8S_TOOL_TIMEOUT_SEC": {"0", "121", "9223372037", "x"},
		"PAM_K8S_TOOL_MAX_BYTES":   {"65535", "16777217", "x"},
	} {
		for _, v := range vals {
			t.Run(k+"="+v, func(t *testing.T) {
				t.Setenv(k, v)
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), k) {
					t.Fatalf("%s=%s: %v", k, v, err)
				}
			})
		}
	}
	t.Setenv("PAM_K8S_TOOL_TIMEOUT_SEC", "120")
	t.Setenv("PAM_K8S_TOOL_MAX_BYTES", "65536")
	if cfg, err := Load(); err != nil || cfg.K8sToolTimeout.Seconds() != 120 || cfg.K8sToolMaxBytes != 65536 {
		t.Fatalf("%v %v", cfg, err)
	}
}

// Phase 41: the winrm_exec timeout defaults to 30 s and refuses values outside
// 1–600, including one that would overflow into a duration.
func TestWinRMTimeout(t *testing.T) {
	setMinimal(t)
	if cfg, err := Load(); err != nil || cfg.WinRMTimeout.Seconds() != 30 {
		t.Fatalf("default: %v %v", cfg.WinRMTimeout, err)
	}
	for _, v := range []string{"0", "601", "9223372037", "x"} {
		t.Setenv("PAM_WINRM_TIMEOUT_SEC", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_WINRM_TIMEOUT_SEC") {
			t.Fatalf("PAM_WINRM_TIMEOUT_SEC=%s: %v", v, err)
		}
	}
	t.Setenv("PAM_WINRM_TIMEOUT_SEC", "600")
	if cfg, err := Load(); err != nil || cfg.WinRMTimeout.Seconds() != 600 {
		t.Fatalf("%v %v", cfg, err)
	}
}

// Phase 63: the private hosts a login's servers may name are hosts, each
// normalized, and anything that is not one refuses the start.
func TestOAuthPrivateHosts(t *testing.T) {
	setMinimal(t)
	if cfg, err := Load(); err != nil || len(cfg.OAuthPrivateHosts) != 0 {
		t.Fatalf("default: %v %v", cfg.OAuthPrivateHosts, err)
	}
	t.Setenv("PAM_OAUTH_PRIVATE_HOSTS", " IdP.Internal , 10.0.0.9,[fd00::1] ,")
	cfg, err := Load()
	if err != nil || strings.Join(cfg.OAuthPrivateHosts, "|") != "idp.internal|10.0.0.9|fd00::1" {
		t.Fatalf("%v %v", cfg.OAuthPrivateHosts, err)
	}
	for _, v := range []string{"https://idp.internal", "idp.internal:8443", "*.internal", "idp.internal/x", "idp.internal, bad host"} {
		t.Setenv("PAM_OAUTH_PRIVATE_HOSTS", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_OAUTH_PRIVATE_HOSTS") {
			t.Fatalf("PAM_OAUTH_PRIVATE_HOSTS=%s: %v", v, err)
		}
	}
}

// Phase 42: the SQL Server leg verifies by default, takes strict and require,
// and has no plaintext posture to ask for.
func TestMSSQLTLS(t *testing.T) {
	setMinimal(t)
	if cfg, err := Load(); err != nil || cfg.MSSQLTLS != "verify" {
		t.Fatalf("default: %v %v", cfg, err)
	}
	for _, v := range []string{"disable", "false", "off", "optional", "VERIFY"} {
		t.Setenv("PAM_MSSQL_TLS", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_MSSQL_TLS") {
			t.Fatalf("PAM_MSSQL_TLS=%s: %v", v, err)
		}
	}
	for _, v := range []string{"strict", "require", "verify"} {
		t.Setenv("PAM_MSSQL_TLS", v)
		if cfg, err := Load(); err != nil || cfg.MSSQLTLS != v {
			t.Fatalf("%s: %v %v", v, cfg, err)
		}
	}
}

// Phase 36: rotation is off by default, its period bounded, and the ssh
// password command one plain line (default chpasswd).
func TestRotationSettings(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.RotateAfterDays != 0 || cfg.RotateSSHCommand != "chpasswd" {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	for v, want := range map[string]string{"-1": "0 (off) to 3650", "3651": "0 (off) to 3650", "weekly": "PAM_ROTATE_AFTER_DAYS"} {
		t.Setenv("PAM_ROTATE_AFTER_DAYS", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: %v", v, err)
		}
	}
	t.Setenv("PAM_ROTATE_AFTER_DAYS", "60")
	t.Setenv("PAM_ROTATE_SSH_COMMAND", "sudo -n chpasswd")
	if cfg, err := Load(); err != nil || cfg.RotateAfterDays != 60 || cfg.RotateSSHCommand != "sudo -n chpasswd" {
		t.Fatalf("set: %+v %v", cfg, err)
	}
	for _, bad := range []string{"chpasswd\nreboot", strings.Repeat("x", 257)} {
		t.Setenv("PAM_ROTATE_SSH_COMMAND", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_ROTATE_SSH_COMMAND") {
			t.Fatalf("%q accepted: %v", bad, err)
		}
	}
}

// Phase 37: Kubernetes discovery is off by default; on, it names its API
// server (in-cluster, or a URL with a CA and a token file), the cluster's
// token issuer, and needs the issuers file and the front door it binds
// workloads for.
func TestK8sDiscovery(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.K8sDiscoveryOn() {
		t.Fatalf("default: %v %v", cfg.K8sDiscovery, err)
	}
	t.Setenv("PAM_K8S_NAMESPACES", "agents")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "need PAM_K8S_DISCOVERY") {
		t.Fatalf("namespaces without discovery: %v", err)
	}
	t.Setenv("PAM_K8S_DISCOVERY", "in-cluster")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_K8S_ISSUER") || !strings.Contains(err.Error(), "PAM_AGENT_ISSUERS_FILE") {
		t.Fatalf("in-cluster without issuer: %v", err)
	}
	t.Setenv("PAM_K8S_ISSUER", "https://kubernetes.default.svc.cluster.local")
	t.Setenv("PAM_AGENT_ISSUERS_FILE", "issuers.yaml")
	cfg, err = Load()
	if err != nil || !cfg.K8sDiscoveryOn() || cfg.K8sIssuer == "" || len(cfg.K8sNamespaces) != 1 {
		t.Fatalf("in-cluster: %+v %v", cfg, err)
	}
	t.Setenv("PAM_K8S_TOKEN_FILE", "/tmp/t")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "only to an explicit API server URL") {
		t.Fatalf("token file with in-cluster: %v", err)
	}
	t.Setenv("PAM_K8S_DISCOVERY", "https://api.example:6443")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_K8S_CA_FILE and PAM_K8S_TOKEN_FILE") {
		t.Fatalf("URL without CA file: %v", err)
	}
	t.Setenv("PAM_K8S_CA_FILE", "/tmp/ca")
	if _, err := Load(); err != nil {
		t.Fatalf("URL with both files: %v", err)
	}
	for _, bad := range []string{"http://api:6443", "https://api:6443/x", "kubernetes", "https://u:p@api"} {
		t.Setenv("PAM_K8S_DISCOVERY", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_K8S_DISCOVERY must be") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	t.Setenv("PAM_K8S_DISCOVERY", "https://api:6443")
	t.Setenv("PAM_K8S_NAMESPACES", "agents,Bad_NS")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), `"Bad_NS" is not a namespace name`) {
		t.Fatalf("bad namespace: %v", err)
	}
	t.Setenv("PAM_K8S_NAMESPACES", "")
	t.Setenv("PAM_MCP_ADDR", "off")
	t.Setenv("PAM_POLICY_FILE", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "the MCP front door") {
		t.Fatalf("discovery without the front door: %v", err)
	}
}

// Phase 39: the SIEM export is off by default, takes one sink, refuses a
// plaintext or user-bearing collector off loopback, a syslog address that is
// not tls://host:port, knobs outside their bounds, and settings no sink uses.
func TestSIEMConfig(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.SIEMOn() || cfg.SIEMBatch != 500 || cfg.SIEMInterval.Seconds() != 10 || cfg.SIEMTimeout.Seconds() != 30 || cfg.SIEMLagAlert != 10000 {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	t.Setenv("PAM_SIEM_CA", "/tmp/ca.pem")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "need PAM_SIEM_URL or PAM_SIEM_SYSLOG") {
		t.Fatalf("CA without a sink: %v", err)
	}
	t.Setenv("PAM_SIEM_URL", "https://siem.example/ingest?channel=pam")
	if cfg, err := Load(); err != nil || !cfg.SIEMOn() {
		t.Fatalf("https collector: %v", err)
	}
	for _, bad := range []string{"http://siem.example/ingest", "https://user:pw@siem.example/", "siem.example", "https://siem.example/#x"} {
		t.Setenv("PAM_SIEM_URL", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_SIEM_URL must be") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	t.Setenv("PAM_SIEM_URL", "http://127.0.0.1:8088/ingest")
	if _, err := Load(); err != nil {
		t.Fatalf("loopback http: %v", err)
	}
	t.Setenv("PAM_REQUIRE_HTTPS", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "never with PAM_REQUIRE_HTTPS") {
		t.Fatalf("loopback http with REQUIRE_HTTPS: %v", err)
	}
	t.Setenv("PAM_REQUIRE_HTTPS", "")
	t.Setenv("PAM_SIEM_SYSLOG", "tls://syslog.example:6514")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "exclusive") {
		t.Fatalf("two sinks: %v", err)
	}
	t.Setenv("PAM_SIEM_URL", "")
	if cfg, err := Load(); err != nil || !cfg.SIEMOn() {
		t.Fatalf("syslog: %v", err)
	}
	for _, bad := range []string{"udp://syslog.example:514", "tcp://syslog.example:514", "tls://syslog.example", "syslog.example:6514", "tls://syslog.example:6514/x"} {
		t.Setenv("PAM_SIEM_SYSLOG", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_SIEM_SYSLOG must be tls://host:port") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	t.Setenv("PAM_SIEM_SYSLOG", "tls://syslog.example:6514")
	t.Setenv("PAM_SIEM_TOKEN_FILE", "/tmp/token")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "apply to PAM_SIEM_URL") {
		t.Fatalf("token with syslog: %v", err)
	}
	t.Setenv("PAM_SIEM_TOKEN_FILE", "")
	for k, v := range map[string]string{"PAM_SIEM_BATCH": "0", "PAM_SIEM_INTERVAL_SEC": "3601", "PAM_SIEM_TIMEOUT_SEC": "0", "PAM_SIEM_LAG_ALERT": "-1"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), k) {
				t.Fatalf("%s=%s: %v", k, v, err)
			}
		})
	}
	// The export needs no front door: an administration-only instance has a trail.
	t.Setenv("PAM_MCP_ADDR", "off")
	t.Setenv("PAM_POLICY_FILE", "")
	if _, err := Load(); err != nil {
		t.Fatalf("export on an administration-only instance: %v", err)
	}
}

// Phase 68: an external decision point is off unless its URL is set, takes a
// URL a bearer may be sent to and a bound that bounds, and nothing of it is
// set without it.
func TestAuthZENConfig(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.AuthZENURL != "" || cfg.AuthZENTimeout != 2*time.Second || cfg.AuthZENSendArgs {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	for _, alone := range []string{"PAM_AUTHZEN_TOKEN_FILE", "PAM_AUTHZEN_CA"} {
		t.Setenv(alone, "/run/secrets/x")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "need PAM_AUTHZEN_URL") {
			t.Fatalf("%s alone: %v", alone, err)
		}
		t.Setenv(alone, "")
	}
	t.Setenv("PAM_AUTHZEN_SEND_ARGS", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "need PAM_AUTHZEN_URL") {
		t.Fatalf("PAM_AUTHZEN_SEND_ARGS alone: %v", err)
	}
	t.Setenv("PAM_AUTHZEN_URL", " https://pdp.example.com/tenant1 ")
	t.Setenv("PAM_AUTHZEN_TOKEN_FILE", "/run/secrets/pdp")
	t.Setenv("PAM_AUTHZEN_TIMEOUT_MS", "750")
	cfg, err = Load()
	if err != nil || cfg.AuthZENURL != "https://pdp.example.com/tenant1" || cfg.AuthZENTokenFile != "/run/secrets/pdp" || cfg.AuthZENTimeout != 750*time.Millisecond || !cfg.AuthZENSendArgs {
		t.Fatalf("set: %+v %v", cfg, err)
	}
	for _, v := range []string{"http://pdp.example.com", "https://pdp.example.com?x=1", "https://u:p@pdp.example.com", "pdp.example.com", "https://pdp.example.com/#a"} {
		t.Setenv("PAM_AUTHZEN_URL", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_AUTHZEN_URL") {
			t.Fatalf("PAM_AUTHZEN_URL=%s: %v", v, err)
		}
	}
	t.Setenv("PAM_AUTHZEN_URL", "http://127.0.0.1:8181")
	for _, v := range []string{"0", "99", "30001", "-5", "fast"} {
		t.Setenv("PAM_AUTHZEN_TIMEOUT_MS", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_AUTHZEN_TIMEOUT_MS") {
			t.Fatalf("PAM_AUTHZEN_TIMEOUT_MS=%s: %v", v, err)
		}
	}
	t.Setenv("PAM_AUTHZEN_TIMEOUT_MS", "100")
	t.Setenv("PAM_AUTHZEN_SEND_ARGS", "yes")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_AUTHZEN_SEND_ARGS") {
		t.Fatalf("a loose boolean: %v", err)
	}
}

// Gap G78: the address a proof of possession is held to is a URL agents can
// reach, and nothing looser.
func TestMCPURL(t *testing.T) {
	setMinimal(t)
	if cfg, err := Load(); err != nil || cfg.MCPURL != "" {
		t.Fatalf("default: %q %v", cfg.MCPURL, err)
	}
	t.Setenv("PAM_MCP_URL", " https://pam.example.com/mcp ")
	if cfg, err := Load(); err != nil || cfg.MCPURL != "https://pam.example.com/mcp" {
		t.Fatalf("set: %q %v", cfg.MCPURL, err)
	}
	for _, v := range []string{"http://pam.example.com/mcp", "pam.example.com/mcp", "https://pam.example.com/mcp?x=1", "https://u:p@pam.example.com/mcp", "https://pam.example.com/mcp#a"} {
		t.Setenv("PAM_MCP_URL", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_MCP_URL") {
			t.Fatalf("PAM_MCP_URL=%s: %v", v, err)
		}
	}
	t.Setenv("PAM_MCP_URL", "http://127.0.0.1:8080/mcp")
	if _, err := Load(); err != nil {
		t.Fatalf("a loopback address: %v", err)
	}
}

// TestDatabaseSchema: PAM_DATABASE_SCHEMA (PAMv2's Phase 3) names a plain
// lower-case schema, never one of PostgreSQL's own, and needs PostgreSQL.
func TestDatabaseSchema(t *testing.T) {
	setMinimal(t)
	t.Setenv("PAM_DATABASE_URL", "postgres://u:p@db:5432/pamv2")
	t.Setenv("PAM_DATABASE_SCHEMA", "broker")
	if cfg, err := Load(); err != nil || cfg.DatabaseSchema != "broker" {
		t.Fatalf("a schema of the server's database: %+v %v", cfg, err)
	}
	for _, bad := range []string{"Broker", "pg_temp", "information_schema", "a;b", "public"} {
		t.Setenv("PAM_DATABASE_SCHEMA", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_DATABASE_SCHEMA") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	t.Setenv("PAM_DATABASE_SCHEMA", "broker")
	t.Setenv("PAM_DATABASE_URL", "memory")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PAM_DATABASE_SCHEMA needs") {
		t.Fatalf("a schema with the in-memory store: %v", err)
	}
}
