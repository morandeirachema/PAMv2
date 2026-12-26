package config

import (
	"strings"
	"testing"
)

// TestLoadRejectsBadValues pins the config validation surface: internal/config
// is the sole validator of the PAM_* environment, and a rule that silently stops
// rejecting a bad value would let a fat-fingered setting disable a security
// control (throttling off, retention deleting, an enum falling back to its
// permissive default). Each case sets the minimal valid baseline plus one bad
// variable and asserts Load reports it. It complements the individual guards in
// config_test.go by covering the rules those did not reach.
func TestLoadRejectsBadValues(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string // a substring the accumulated error must contain
	}{
		{"sftp mode enum", map[string]string{"PAM_SSH_SFTP": "bogus"}, "PAM_SSH_SFTP must be one of"},
		{"analytics baseline days", map[string]string{"PAM_ANALYTICS_BASELINE_DAYS": "400"}, "PAM_ANALYTICS_BASELINE_DAYS"},
		{"analytics sweep limit", map[string]string{"PAM_ANALYTICS_SWEEP_LIMIT": "-1"}, "PAM_ANALYTICS_SWEEP_LIMIT"},
		{"analytics mint limit", map[string]string{"PAM_ANALYTICS_MINT_LIMIT": "-1"}, "PAM_ANALYTICS_MINT_LIMIT"},
		{"source allowlist not a CIDR", map[string]string{"PAM_SOURCE_ALLOWLIST": "10.0.0.0/8, 10.1.2.3"}, "PAM_SOURCE_ALLOWLIST"},
		{"an http issuer in the list", map[string]string{"PAM_APP_SECRETS_ENABLED": "true", "PAM_APP_OIDC_AUDIENCE": "pamv1", "PAM_APP_OIDC_ISSUER": "https://token.actions.githubusercontent.com,http://k8s.internal"}, "PAM_APP_OIDC_ISSUER"},
		{"an issuer twice", map[string]string{"PAM_APP_SECRETS_ENABLED": "true", "PAM_APP_OIDC_AUDIENCE": "pamv1", "PAM_APP_OIDC_ISSUER": "https://a.example,https://a.example"}, "PAM_APP_OIDC_ISSUER"},
		{"a fixed JWKS URL with several issuers", map[string]string{"PAM_APP_SECRETS_ENABLED": "true", "PAM_APP_OIDC_AUDIENCE": "pamv1", "PAM_APP_OIDC_ISSUER": "https://a.example,https://b.example", "PAM_APP_OIDC_JWKS_URL": "https://a.example/keys"}, "PAM_APP_OIDC_JWKS_URL"},
		{"deleted keep days", map[string]string{"PAM_DELETED_KEEP_DAYS": "366"}, "PAM_DELETED_KEEP_DAYS"},
		{"negative deleted keep days", map[string]string{"PAM_DELETED_KEEP_DAYS": "-1"}, "PAM_DELETED_KEEP_DAYS"},
		{"secret versions", map[string]string{"PAM_SECRET_VERSIONS": "21"}, "PAM_SECRET_VERSIONS"},
		{"app oidc without app secrets", map[string]string{"PAM_APP_OIDC_ISSUER": "https://issuer.example", "PAM_APP_OIDC_AUDIENCE": "pamv1"}, "PAM_APP_SECRETS_ENABLED"},
		{"app oidc over http", map[string]string{"PAM_APP_SECRETS_ENABLED": "true", "PAM_APP_OIDC_ISSUER": "http://issuer.example", "PAM_APP_OIDC_AUDIENCE": "pamv1"}, "https://"},
		{"app oidc without an audience", map[string]string{"PAM_APP_SECRETS_ENABLED": "true", "PAM_APP_OIDC_ISSUER": "https://issuer.example"}, "PAM_APP_OIDC_AUDIENCE"},
		{"app oidc audience alone", map[string]string{"PAM_APP_OIDC_AUDIENCE": "pamv1"}, "PAM_APP_OIDC_ISSUER"},
		{"conjur refresh minutes", map[string]string{"PAM_CONJUR_REFRESH_MIN": "5000"}, "PAM_CONJUR_REFRESH_MIN"},
		{"cert remind days", map[string]string{"PAM_CERT_REMIND_DAYS": "400"}, "PAM_CERT_REMIND_DAYS"},
		{"rdp clipboard enum", map[string]string{"PAM_RDP_CLIPBOARD": "maybe"}, "PAM_RDP_CLIPBOARD must be one of"},
		{"rdp clipboard audit enum", map[string]string{"PAM_RDP_CLIPBOARD_AUDIT": "partial"}, "PAM_RDP_CLIPBOARD_AUDIT must be one of"},
		{"negative recording retention", map[string]string{"PAM_RECORDING_RETENTION_DAYS": "-1"}, "PAM_RECORDING_RETENTION_DAYS"},
		{"retention interval too small", map[string]string{"PAM_RETENTION_INTERVAL_HOURS": "0"}, "PAM_RETENTION_INTERVAL_HOURS"},
		{"audit forward bad proto", map[string]string{"PAM_AUDIT_FORWARD_ADDR": "siem:514", "PAM_AUDIT_FORWARD_PROTO": "sctp"}, "PAM_AUDIT_FORWARD_PROTO"},
		{"audit forward bad format", map[string]string{"PAM_AUDIT_FORWARD_ADDR": "siem:514", "PAM_AUDIT_FORWARD_PROTO": "tls", "PAM_AUDIT_FORWARD_FORMAT": "xml"}, "PAM_AUDIT_FORWARD_FORMAT"},
		{"audit forward CA without tls", map[string]string{"PAM_AUDIT_FORWARD_ADDR": "siem:514", "PAM_AUDIT_FORWARD_PROTO": "tcp", "PAM_AUDIT_FORWARD_CA": "/ca.pem"}, "PAM_AUDIT_FORWARD_CA requires"},
		{"negative max sessions", map[string]string{"PAM_MAX_SESSIONS_PER_USER": "-1"}, "PAM_MAX_SESSIONS_PER_USER"},
		{"inverted business hours", map[string]string{"PAM_ANALYTICS_BUSINESS_START": "18", "PAM_ANALYTICS_BUSINESS_END": "9"}, "PAM_ANALYTICS_BUSINESS_START/_END"},
		{"zsp cert ttl too short", map[string]string{"PAM_SSH_CA_KEY": "/data/ca", "PAM_SSH_CERT_TTL_MIN": "0"}, "PAM_SSH_CERT_TTL_MIN must be >= 1"},
		// PAMv2's Phase 27: where the authority's key lives.
		{"ssh ca provider unknown", map[string]string{"PAM_SSH_CA_PROVIDER": "kms"}, "PAM_SSH_CA_PROVIDER must be local, pkcs11 or vault-transit"},
		{"ssh ca pkcs11 without a module", map[string]string{"PAM_SSH_CA_PROVIDER": "pkcs11"}, "PAM_SSH_CA_PROVIDER=pkcs11 needs PAM_SSH_CA_PKCS11_MODULE"},
		{"ssh ca transit without a key", map[string]string{"PAM_SSH_CA_PROVIDER": "vault-transit", "PAM_SSH_CA_TRANSIT_ADDR": "https://vault:8200", "PAM_SSH_CA_TRANSIT_TOKEN": "t"}, "PAM_SSH_CA_PROVIDER=vault-transit needs PAM_SSH_CA_TRANSIT_KEY"},
		{"ssh ca key file beside a provider", map[string]string{"PAM_SSH_CA_PROVIDER": "pkcs11", "PAM_SSH_CA_PKCS11_MODULE": "/lib/softhsm.so", "PAM_SSH_CA_KEY": "/data/ca"}, "PAM_SSH_CA_KEY is the local provider's key file"},
		{"ssh ca provider cert ttl", map[string]string{"PAM_SSH_CA_PROVIDER": "vault-transit", "PAM_SSH_CA_TRANSIT_ADDR": "https://vault:8200", "PAM_SSH_CA_TRANSIT_TOKEN": "t", "PAM_SSH_CA_TRANSIT_KEY": "k", "PAM_SSH_CERT_TTL_MIN": "0"}, "PAM_SSH_CERT_TTL_MIN must be >= 1"},
		// PAMv2's Phase 32: the evidence bucket, off unless named.
		{"an evidence setting with no bucket", map[string]string{"PAM_EVIDENCE_S3_ENDPOINT": "https://minio:9000"}, "PAM_EVIDENCE_S3_ENDPOINT needs PAM_EVIDENCE_S3_BUCKET"},
		{"evidence retention with no bucket", map[string]string{"PAM_EVIDENCE_S3_RETAIN_DAYS": "30"}, "PAM_EVIDENCE_S3_RETAIN_DAYS needs PAM_EVIDENCE_S3_BUCKET"},
		{"an evidence bucket with no retention", map[string]string{"PAM_EVIDENCE_S3_BUCKET": "pam-evidence"}, "PAM_EVIDENCE_S3_RETAIN_DAYS must be between 1 and 36500"},
		{"an evidence kind unknown", map[string]string{"PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30", "PAM_EVIDENCE_S3_STORE": "checkpoints,videos"}, "PAM_EVIDENCE_S3_STORE"},
		{"one evidence key of two", map[string]string{"PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30", "PAM_EVIDENCE_S3_ACCESS_KEY": "AKIA"}, "the access key and the secret key are set together"},
		{"an evidence endpoint with a path", map[string]string{"PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30", "PAM_EVIDENCE_S3_ENDPOINT": "https://minio:9000/pam"}, "PAM_EVIDENCE_S3_*: endpoint"},
		{"checkpoints in the bucket, interval", map[string]string{"PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30", "PAM_AUDIT_CHECKPOINT_INTERVAL_MIN": "0"}, "PAM_AUDIT_CHECKPOINT_INTERVAL_MIN"},
		{"an evidence endpoint over http", map[string]string{"PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30", "PAM_EVIDENCE_S3_ENDPOINT": "http://minio:9000"}, "PAM_EVIDENCE_S3_ALLOW_HTTP=true"},
		{"a lock shorter than the recordings' retention", map[string]string{"PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30", "PAM_RECORDING_RETENTION_DAYS": "90"}, "is shorter than PAM_RECORDING_RETENTION_DAYS"},
		{"an evidence bucket on AWS, air-gapped", map[string]string{"PAM_OT_AIRGAP": "true", "PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30"}, "PAM_EVIDENCE_S3_BUCKET with no PAM_EVIDENCE_S3_ENDPOINT is AWS S3"},
		{"an evidence endpoint not allowed, air-gapped", map[string]string{"PAM_OT_AIRGAP": "true", "PAM_EVIDENCE_S3_BUCKET": "pam-evidence", "PAM_EVIDENCE_S3_RETAIN_DAYS": "30", "PAM_EVIDENCE_S3_ENDPOINT": "https://minio.ot.local"}, "add PAM_EVIDENCE_S3_ENDPOINT to PAM_OT_AIRGAP_ALLOW"},
		// PAMv2's Phase 33: just-in-time directory groups.
		{"directory groups without a directory", map[string]string{"PAM_DIRECTORY_GROUPS_FILE": "/etc/pam/groups.yaml"}, "PAM_DIRECTORY_GROUPS_FILE needs PAM_LDAP_URL"},
		{"a group writer without groups", map[string]string{"PAM_DIRECTORY_GROUP_BIND_DN": "CN=pam-groups,DC=x", "PAM_DIRECTORY_GROUP_BIND_PASSWORD": "pw"}, "need PAM_DIRECTORY_GROUPS_FILE"},
		{"a group writer without a password", map[string]string{"PAM_LDAP_URL": "ldaps://dc:636", "PAM_DIRECTORY_GROUPS_FILE": "/etc/pam/groups.yaml", "PAM_DIRECTORY_GROUP_BIND_DN": "CN=pam-groups,DC=x"}, "are set together"},
		{"group reconcile minutes", map[string]string{"PAM_LDAP_URL": "ldaps://dc:636", "PAM_DIRECTORY_GROUPS_FILE": "/etc/pam/groups.yaml", "PAM_DIRECTORY_GROUP_RECONCILE_MIN": "0"}, "PAM_DIRECTORY_GROUP_RECONCILE_MIN"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setRequired(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			_, err := Load()
			if err == nil {
				t.Fatalf("Load() succeeded; want an error containing %q", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Load() error = %q; want it to contain %q", err.Error(), c.want)
			}
		})
	}
}

// TestLoadAcceptsRichValidConfig is the positive guard: a configuration that
// exercises the enums and bounds at non-default values, and turns on the
// enable-gated blocks (audit forwarding, the SVID token-exchange chain), must
// pass. It catches a validation rule that has started false-rejecting a valid
// setting — the failure mode a purely negative test cannot see.
func TestLoadAcceptsRichValidConfig(t *testing.T) {
	setRequired(t)
	for k, v := range map[string]string{
		"PAM_SSH_SFTP":                      "readonly",
		"PAM_SSH_SFTP_CAPTURE":              "all",
		"PAM_SSH_SFTP_CAPTURE_MAX_MB":       "1024",
		"PAM_RDP_CLIPBOARD":                 "readonly",
		"PAM_RDP_CLIPBOARD_AUDIT":           "full",
		"PAM_ANALYTICS_BASELINE_DAYS":       "30",
		"PAM_ANALYTICS_SWEEP_LIMIT":         "0",
		"PAM_ANALYTICS_MINT_LIMIT":          "0",
		"PAM_SOURCE_ALLOWLIST":              "10.0.0.0/8, 192.0.2.7/32",
		"PAM_ANALYTICS_BUSINESS_START":      "8",
		"PAM_ANALYTICS_BUSINESS_END":        "18",
		"PAM_ANALYTICS_TIMEZONE":            "Europe/Madrid",
		"PAM_CERT_REMIND_DAYS":              "14",
		"PAM_DELETED_KEEP_DAYS":             "365",
		"PAM_CONJUR_REFRESH_MIN":            "60",
		"PAM_RECORDING_RETENTION_DAYS":      "90",
		"PAM_AUDIT_RETENTION_DAYS":          "365",
		"PAM_RETENTION_INTERVAL_HOURS":      "24",
		"PAM_MAX_SESSIONS_PER_USER":         "5",
		"PAM_MAX_SESSIONS_TOTAL":            "50",
		"PAM_AUDIT_FORWARD_ADDR":            "siem.example:6514",
		"PAM_AUDIT_FORWARD_PROTO":           "tls",
		"PAM_AUDIT_FORWARD_FORMAT":          "cef",
		"PAM_AUDIT_FORWARD_CA":              "/etc/pam/siem-ca.pem",
		"PAM_AUDIT_FORWARD_INTERVAL_SEC":    "10",
		"PAM_SSH_CA_KEY":                    "/data/ca",
		"PAM_SSH_CERT_TTL_MIN":              "15",
		"PAM_LDAP_URL":                      "ldaps://dc.example:636",
		"PAM_EVIDENCE_S3_BUCKET":            "pam-evidence",
		"PAM_EVIDENCE_S3_ENDPOINT":          "http://minio:9000",
		"PAM_EVIDENCE_S3_ALLOW_HTTP":        "true",
		"PAM_EVIDENCE_S3_PREFIX":            "pam/prod",
		"PAM_EVIDENCE_S3_ACCESS_KEY":        "pam-writer",
		"PAM_EVIDENCE_S3_SECRET_KEY":        "pam-writer-secret-0123456789",
		"PAM_EVIDENCE_S3_RETAIN_DAYS":       "2555",
		"PAM_EVIDENCE_S3_STORE":             "checkpoints, archive",
		"PAM_DIRECTORY_GROUPS_FILE":         "/etc/pam/groups.yaml",
		"PAM_DIRECTORY_GROUP_BIND_DN":       "CN=pam-groups,DC=example,DC=com",
		"PAM_DIRECTORY_GROUP_BIND_PASSWORD": "pw",
		"PAM_DIRECTORY_GROUP_RECONCILE_MIN": "5",
	} {
		t.Setenv(k, v)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() rejected a valid rich config: %v", err)
	}
	if !cfg.EvidenceKeeps("checkpoints") || cfg.EvidenceKeeps("recordings") || cfg.EvidenceConfig().RetainDays != 2555 {
		t.Fatalf("the evidence bucket's settings: %+v", cfg.EvidenceConfig())
	}
}
