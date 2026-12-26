// pam-server runs the PAMv1 API and portal.
//
// Utility flags:
//
//	-genkey       print a fresh vault master key (PAM_MASTER_KEY) and exit
//	-hashkey      read an emergency break-glass key from stdin and print its
//	              SHA-256 hex (PAM_BREAK_GLASS_KEY_HASH); the plaintext key is
//	              then sealed offline (envelope / safe) and never stored.
//	-healthcheck  probe the local /healthz endpoint and exit 0 if healthy
//	              (used by the container HEALTHCHECK on the shell-less image).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	agentconfig "github.com/morandeirachema/pamv2/internal/agents/config"
	"github.com/morandeirachema/pamv2/internal/agents/program"
	agentpg "github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/fips"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auditfwd"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/banner"
	"github.com/morandeirachema/pamv2/internal/clientcert"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/config"
	"github.com/morandeirachema/pamv2/internal/conjur"
	"github.com/morandeirachema/pamv2/internal/dirgroups"
	"github.com/morandeirachema/pamv2/internal/escrow"
	"github.com/morandeirachema/pamv2/internal/evidence"
	"github.com/morandeirachema/pamv2/internal/icap"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/keycustody"
	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/maint"
	"github.com/morandeirachema/pamv2/internal/ocsf"
	"github.com/morandeirachema/pamv2/internal/oidc"
	"github.com/morandeirachema/pamv2/internal/oncall"
	"github.com/morandeirachema/pamv2/internal/posture"
	"github.com/morandeirachema/pamv2/internal/probe"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/recording"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/rotationnotice"
	"github.com/morandeirachema/pamv2/internal/saml"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/shamir"
	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/ticket"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/vendor"
	"github.com/morandeirachema/pamv2/internal/winrm"
	"github.com/morandeirachema/pamv2/internal/worm"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Build metadata, set at link time by the release build:
//
//	go build -ldflags="-X main.version=v0.10.0 -X main.commit=$(git rev-parse --short HEAD)"
//
// They are plain package-level variables rather than constants because that is
// the only thing `-X` can write to. An unset build reports "dev", which is the
// honest answer for a binary someone compiled themselves.
//
// This exists because "which build is this?" was previously unanswerable for a
// running pam-server — no flag, no log line, no metric — and for a security
// product that is a poor position to be in during an incident.
var (
	version = "dev"
	commit  = "none"
)

// buildInfo renders the version and commit as a single human-readable string.
// buildInfo is the version, the commit, and which build this is: "standard"
// or the FIPS build's module and mode (PAMv2's Phase 22).
func buildInfo() string { return version + " (" + commit + ") " + fips.Build() }

// main parses the utility flags and dispatches: -genkey prints a fresh vault
// master key, -hashkey prints the SHA-256 of a break-glass key read from stdin,
// -rotate-kek re-encrypts secrets under a new master key, -split-key emits
// Shamir shares of a break-glass key, -verify-export checks an evidence pack
// offline, -checkpolicy, -merge-people and -rewrap are the agent broker's
// (PAMv2's Phase 7), and the default path runs the server.
func main() {
	genkey := flag.Bool("genkey", false, "print a new vault master key and exit")
	hashkey := flag.Bool("hashkey", false, "read a break-glass key from stdin, print its SHA-256 hex and exit")
	rotateKEK := flag.Bool("rotate-kek", false, "re-encrypt every vaulted secret under a new KEK and exit (any provider, via PAM_KEK_*/PAM_NEW_KEK_* — also how you migrate local\u21c4KMS\u21c4HSM)")
	splitKey := flag.Bool("split-key", false, "read a break-glass key from stdin and print N Shamir shares (PAM_BREAK_GLASS_SHARES / _THRESHOLD)")
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit 0 if healthy (for container HEALTHCHECK)")
	showVersion := flag.Bool("version", false, "print the build version and commit, then exit")
	// The agent broker's utility flags, pam-server's since PAMv2's Phase 7.
	checkpolicy := flag.String("checkpolicy", "", "validate an agent broker policy file (PAM_POLICY_FILE) and exit (0 = ok)")
	mergePeople := flag.Bool("merge-people", false, "show who gains what when the agent broker's people join the server's (PAMv2 Phase 4); with -confirm, move them")
	sameNames := flag.String("same", "", "with -merge-people: names both programs hold that are one person, comma-separated")
	confirmDigest := flag.String("confirm", "", "with -merge-people: the digest of the plan you read; moves the people")
	oneName := flag.Bool("one-name", false, "list the rows one name per person (PAMv2 Phase 9) would make one; with -keep, keep those spellings' rows and delete the others'; an account deleted so loses its sign-ins, factors and grants too")
	var keepNames evidence.ListFlag
	flag.Var(&keepNames, "keep", "with -one-name: a spelling whose rows survive its clashes (repeatable, or comma-separated)")
	carryChainKey := flag.Bool("carry-chain-key", false, "in the agent broker's environment, before its database moves beside a server's: seal its chain key a second time as audit_hmac_key_before, so its chain from before the move verifies there, and exit")
	doRewrap := flag.Bool("rewrap", false, "re-seal every agent broker vault token under PAM_MASTER_KEY, opening them with PAM_MASTER_KEY_OLD, and exit")
	// The offline check of an evidence pack (GET /api/audit/export?format=pack),
	// both programs' since PAMv2's Phase 6 and this binary's alone since Phase 7.
	verifyExport := flag.String("verify-export", "", "check an evidence pack (GET /api/audit/export?format=pack), a file or s3://BUCKET/KEY (with PAM_EVIDENCE_S3_*), offline and exit 1 unless it verifies")
	var vx evidence.FileArgs
	var trust, heads evidence.ListFlag
	flag.Var(&trust, "trust", "with -verify-export: a public key (hex) or kid you archived; repeatable or comma-separated")
	flag.Var(&heads, "head", "with -verify-export: a head archived from GET /api/audit/head; repeatable")
	flag.StringVar(&vx.Previous, "previous", "", "with -verify-export: the pack of the period before, to prove no row fell between them")
	flag.BoolVar(&vx.AllowUnanchored, "allow-unanchored", false, "with -verify-export: accept a pack no trusted key or archived head anchors")
	// The offline check of exported checkpoints (PAMv2's Phase 25): the files
	// and a trusted key, and no server.
	verifyCheckpoints := flag.String("verify-checkpoints", "", "check a checkpoint file, a directory of them (PAM_AUDIT_CHECKPOINT_DIR), or a bucket's (s3://BUCKET[/KEY], with PAM_EVIDENCE_S3_*), offline with -trust, and exit 1 unless they verify")
	// The offline opening of an escrow export (PAMv2's Phase 20): the file
	// and the recipient's private key, and nothing else.
	openEscrow := flag.String("open-escrow", "", "open an escrow export offline with -key and print its secrets as JSON, then exit")
	escrowKey := flag.String("key", "", "with -open-escrow: the recipient's private key (PEM)")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Println("pam-server", buildInfo())
	case *genkey:
		if err := runGenKey(); err != nil {
			fatal(err)
		}
	case *hashkey:
		if err := runHashKey(); err != nil {
			fatal(err)
		}
	case *rotateKEK:
		if err := runRotateKEK(); err != nil {
			fatal(err)
		}
	case *splitKey:
		if err := runSplitKey(); err != nil {
			fatal(err)
		}
	case *healthcheck:
		if err := runHealthcheck(); err != nil {
			fatal(err)
		}
	case *checkpolicy != "":
		n, err := program.CheckPolicy(*checkpolicy)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("ok: %d rules\n", n)
	case *mergePeople:
		if err := program.RunMergePeople(*sameNames, *confirmDigest, os.Stdout); err != nil {
			fatal(err)
		}
	case *oneName:
		if err := runOneName(keepNames, os.Stdout); err != nil {
			fatal(err)
		}
	case *carryChainKey:
		if err := program.CarryChainKey(); err != nil {
			fatal(err)
		}
	case *doRewrap:
		if err := program.RunRewrap(); err != nil {
			fatal(err)
		}
	case *openEscrow != "":
		if err := runOpenEscrow(*openEscrow, *escrowKey, os.Stdout); err != nil {
			fatal(err)
		}
	case *verifyCheckpoints != "":
		ok, err := runVerifyCheckpoints(*verifyCheckpoints, trust, os.Stdout)
		if err != nil {
			fatal(err)
		}
		if !ok {
			os.Exit(1)
		}
	case *verifyExport != "":
		vx.Trust, vx.Heads, vx.Read = trust, heads, evidenceReader()
		ok, err := evidence.CheckFile(*verifyExport, vx, os.Stdout)
		if err != nil {
			fatal(err)
		}
		if !ok {
			os.Exit(1)
		}
	default:
		if err := run(); err != nil {
			fatal(err)
		}
	}
}

// runGenKey prints a freshly generated vault master key (the PAM_MASTER_KEY
// value) to stdout.
func runGenKey() error {
	key, err := vault.GenerateMasterKey()
	if err != nil {
		return err
	}
	fmt.Println(key)
	return nil
}

// runHashKey reads the emergency break-glass key from stdin and prints its
// SHA-256 as hex — the only form of it the server is ever configured with
// (PAM_BREAK_GLASS_KEY_HASH). An empty stdin is refused: hashing the empty
// string would yield a syntactically valid but unusable break-glass hash.
func runHashKey() error {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return fmt.Errorf("no key on stdin (would hash the empty string, yielding an unusable break-glass hash)")
	}
	sum := sha256.Sum256([]byte(key))
	fmt.Println(hex.EncodeToString(sum[:]))
	return nil
}

// runHealthcheck probes the local liveness endpoint and exits non-zero unless it
// returns 200. It exists so a container HEALTHCHECK works on the distroless image
// (which has no shell or curl): `pam-server -healthcheck` targets the configured
// PAM_LISTEN_ADDR on the loopback.
func runHealthcheck() error {
	addr := os.Getenv("PAM_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("PAM_LISTEN_ADDR %q: %w", addr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1" // the server binds all interfaces; probe loopback
	}
	// Match the scheme the server actually serves: when native TLS is configured
	// the server speaks HTTPS, so an http:// probe would mark a healthy TLS server
	// unhealthy. The probe targets loopback for liveness only, so it does not verify
	// the certificate (InsecureSkipVerify is safe here — it authenticates nothing).
	scheme := "http"
	client := &http.Client{Timeout: 3 * time.Second}
	if os.Getenv("PAM_TLS_CERT") != "" && os.Getenv("PAM_TLS_KEY") != "" {
		scheme = "https"
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- loopback liveness probe only; authenticates nothing
	}
	resp, err := client.Get(scheme + "://" + net.JoinHostPort(host, port) + "/healthz") // #nosec G704 -- host is the configured PAM_LISTEN_ADDR on loopback, not user input
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %d", resp.StatusCode)
	}
	return nil
}

// applyStoredConfig overlays DB-persisted configuration overrides (Phase 12) onto
// cfg, decrypting secret settings with the vault. Overrides cover identity
// backends, SSO, and operational policy; bootstrap/transport settings are not
// overridable. Applied at startup, so changes take effect on the next restart.
func applyStoredConfig(ctx context.Context, st store.Store, v *vault.Vault, cfg *config.Config, log *slog.Logger) error {
	settings, err := st.ListSettings(ctx)
	if err != nil {
		return fmt.Errorf("load config overrides: %w", err)
	}
	if len(settings) == 0 {
		return nil
	}
	kv := make(map[string]string, len(settings))
	for _, s := range settings {
		val := s.Value
		if s.Secret {
			pt, derr := v.Decrypt(ctx, s.Value, store.ConfigAAD(s.Key))
			if derr != nil {
				return fmt.Errorf("decrypt config setting %s: %w", s.Key, derr)
			}
			val = pt
		}
		kv[s.Key] = val
	}
	if err := config.ApplyOverrides(cfg, kv); err != nil {
		return err
	}
	log.Info("applied stored configuration overrides", "count", len(kv))
	return nil
}

// brokerChainKeys are the keys of the chain this server's own broker wrote
// until PAMv2's Phase 5, when it gave way to the agent broker: loaded only
// when that chain holds a row, so that its records stay listable and
// verifiable until Phase 6 makes the trails one, and never generated for a
// chain nobody wrote. Each comes from its environment variable when set and
// otherwise from shared custody, as it always did.
func brokerChainKeys(ctx context.Context, st store.Store, v *vault.Vault, cfg *config.Config, log *slog.Logger) ([]byte, ed25519.PrivateKey, []ed25519.PublicKey, error) {
	// A malformed setting refuses the start whatever the data, as it always did.
	prev, err := parseEd25519PubKeys(cfg.BrokerAuditSignPrev)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("PAM_BROKER_AUDIT_SIGN_PREV: %w", err)
	}
	rows, err := st.ListBrokerAudit(ctx, 1)
	if err != nil || len(rows) == 0 {
		return nil, nil, nil, err
	}
	key, err := brokerKeyBytes(ctx, st, v, cfg.BrokerAuditKey, "PAM_BROKER_AUDIT_KEY",
		keycustody.NameBrokerAuditKey, auditchain.KeySize, keyText(auditchain.GenerateKeyText), log)
	if err != nil {
		return nil, nil, nil, err
	}
	seed, err := brokerKeyBytes(ctx, st, v, cfg.BrokerAuditSignSeed, "PAM_BROKER_AUDIT_SIGN_SEED",
		keycustody.NameBrokerAuditSignSeed, ed25519.SeedSize, keyText(auditchain.GenerateSignSeedText), log)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, ed25519.NewKeyFromSeed(seed), prev, nil
}

// brokerKeyBytes resolves one broker audit key to its raw bytes and keeps the
// environment and shared custody telling the same story.
//
// Env set: the value is decoded (fatal if malformed) and written through to
// shared custody — seeding it on first sight, so a replica without the variable,
// or a later boot after it is unset, converges on this same key instead of
// silently generating a different one and forking the chain (the pre-write-through
// failure mode: an upgraded deployment unsetting its previously mandatory keys
// would have had its entire honest history read as tampering). If custody already
// holds a DIFFERENT value the two sources disagree, and the response depends on
// which key this is:
//   - the HMAC chain key: fatal. Two chain keys is two histories; whichever wins,
//     honest events under the other verify as tampered. The operator either unsets
//     the variable (adopting the cluster key) or restores the matching value.
//   - the signing seed: the env value wins and custody is CONVERGED to it — an
//     explicit new seed is the documented signing-key-rotation path, and leaving
//     the old seed in custody would silently resurrect the rotated-out signer on
//     the first boot without the variable. The old public key stays verifiable
//     via PAM_BROKER_AUDIT_SIGN_PREV.
//
// Env unset: the shared-custody value (generated on first use, adopted by every
// other replica and restart). Both sources carry standard-base64 text of exactly
// size bytes; anything else is a fatal misconfig, because starting the broker
// with a garbled audit key would fork the chain.
// keyText adapts the chain library's text generators, which give a string, to
// key custody's, which takes bytes.
func keyText(gen func() (string, error)) func() ([]byte, error) {
	return func() ([]byte, error) {
		s, err := gen()
		return []byte(s), err
	}
}

func brokerKeyBytes(ctx context.Context, st store.Store, v *vault.Vault, envValue, envName, custodyName string, size int, generate func() ([]byte, error), log *slog.Logger) ([]byte, error) {
	// Trimmed once so decode, custody seeding and the mismatch comparison all see
	// the same text (base64 decoding tolerates a trailing newline; a comparison
	// that didn't would misread it as a different key).
	envValue = strings.TrimSpace(envValue)
	if envValue != "" {
		raw, err := base64.StdEncoding.DecodeString(envValue)
		if err != nil || len(raw) != size {
			return nil, fmt.Errorf("%s must be base64 of %d bytes", envName, size)
		}
		stored, _, kerr := keycustody.Ensure(ctx, st, v, custodyName, "", func() ([]byte, error) { return []byte(envValue), nil })
		if stored == nil {
			return nil, fmt.Errorf("broker audit key custody (%s): %w", custodyName, kerr)
		}
		if strings.TrimSpace(string(stored)) != envValue {
			if custodyName == keycustody.NameBrokerAuditKey {
				return nil, fmt.Errorf("%s does not match the chain key this cluster already holds in shared custody: refusing to fork the broker audit chain — unset %s to adopt the cluster key, or restore the matching value", envName, envName)
			}
			if cerr := keycustody.Converge(ctx, st, v, custodyName, []byte(envValue)); cerr != nil {
				return nil, fmt.Errorf("broker audit key custody (%s): converge to the explicit %s: %w", custodyName, envName, cerr)
			}
			log.Warn("signing-key rotation: shared custody converged to the explicit seed; the replaced signer verifies only via PAM_BROKER_AUDIT_SIGN_PREV", "name", custodyName, "env", envName)
		}
		return raw, nil
	}
	stored, adopted, kerr := keycustody.Ensure(ctx, st, v, custodyName, "", generate)
	if stored == nil {
		return nil, fmt.Errorf("broker audit key custody (%s): %w", custodyName, kerr)
	}
	if adopted {
		log.Info("adopted the cluster's broker audit key from shared custody", "name", custodyName)
	} else {
		log.Info("generated a broker audit key into shared custody", "name", custodyName)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(stored)))
	if err != nil || len(raw) != size {
		return nil, fmt.Errorf("broker audit key custody (%s): stored value is not base64 of %d bytes", custodyName, size)
	}
	return raw, nil
}

// parseEd25519PubKeys decodes a comma-separated list of base64 ed25519 public
// keys (32 bytes each), for the rotated-out checkpoint signers still trusted
// during a signing-key rotation overlap. An empty string yields no keys.
func parseEd25519PubKeys(s string) ([]ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []ed25519.PublicKey
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("each key must be base64 of %d bytes", ed25519.PublicKeySize)
		}
		out = append(out, ed25519.PublicKey(raw))
	}
	return out, nil
}

// runRotateKEK re-encrypts every vaulted secret from the CURRENT KEK to a NEW one
// and records the rotation in the audit trail. The current KEK is read from the
// usual PAM_KEK_*/PAM_MASTER_KEY variables (any provider — local, vault-transit,
// aws-kms, pkcs11); the new KEK from the parallel PAM_NEW_KEK_*/PAM_NEW_MASTER_KEY
// set (provider defaults to "local", so the classic PAM_NEW_MASTER_KEY workflow
// still works). This makes provider migration (e.g. local→aws-kms) and recovery
// from a compromised KEK possible with the shipped tooling. Run it offline, then
// point the live PAM_KEK_*/PAM_MASTER_KEY at the new KEK and restart.
func runRotateKEK() error {
	oldKEK, err := vault.NewKEK(vault.KEKOptionsFromEnv(""))
	if err != nil {
		return fmt.Errorf("current KEK: %w", err)
	}
	newOpts := vault.KEKOptionsFromEnv("NEW_")
	if newOpts.Provider == "local" && newOpts.MasterKey == "" {
		return fmt.Errorf("PAM_NEW_MASTER_KEY is required for a local new KEK (generate one with -genkey), or set PAM_NEW_KEK_PROVIDER")
	}
	newKEK, err := vault.NewKEK(newOpts)
	if err != nil {
		return fmt.Errorf("new KEK: %w", err)
	}
	oldV, newV := vault.NewWithKEK(oldKEK), vault.NewWithKEK(newKEK)

	dbURL := os.Getenv("PAM_DATABASE_URL")
	if dbURL == "" || dbURL == "memory" {
		return fmt.Errorf("PAM_DATABASE_URL must point at a PostgreSQL database")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, dbURL)
	if err != nil {
		return fmt.Errorf("connect to postgres: %w", err)
	}
	defer st.Close()

	// The rotation opens every secret: it writes to the one trail, chained as
	// the server's rows are (its keys opened under the current KEK, before they
	// are rotated with the rest), and its intent is on the record before the
	// first secret is opened, or nothing is opened (PAMv2's Phase 6).
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := openTrail(ctx, &config.Config{AuditHMACKey: os.Getenv("PAM_AUDIT_HMAC_KEY"), AuditSignSeed: os.Getenv("PAM_AUDIT_SIGN_SEED")}, st, oldV, quiet); err != nil {
		return fmt.Errorf("the audit trail: %w", err)
	}
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "kek-rotation", Action: "vault.kek_rotation_started",
		Detail: fmt.Sprintf("from:%s to:%s", oldKEK.ID(), newKEK.ID())}); err != nil {
		return fmt.Errorf("the rotation could not be recorded, so nothing was rotated: %w", err)
	}

	n, err := maint.RotateVaultKEK(ctx, st, oldV, newV)
	if err != nil {
		return fmt.Errorf("rotation failed after %d secrets: %w", n, err)
	}
	// The agent broker's half in the same run (PAMv2's Phase 14, finding DN):
	// its call outcomes and retained results are sealed under the same KEK, and
	// before this a rotation took a second command, -rewrap. Its walk is one
	// transaction, reads the v1: tokens it sealed before Phase 2 under
	// PAM_MASTER_KEY, and checks every token under the new KEK after; the
	// server's walk is checked again too, so the rotation is reported finished
	// only when neither half holds a token the new KEK cannot open.
	agents := ""
	schema := strings.TrimSpace(os.Getenv("PAM_DATABASE_SCHEMA"))
	has, err := agentpg.HasTables(ctx, dbURL, schema)
	if err != nil {
		return fmt.Errorf("rotated %d of the server's secrets; the agent broker's tables could not be looked for, so they are not rotated: %w", n, err)
	}
	if has {
		from := oldV
		if mk := strings.TrimSpace(os.Getenv("PAM_MASTER_KEY")); mk != "" {
			if from, err = oldV.ReadsV1(mk); err != nil {
				return fmt.Errorf("rotated %d of the server's secrets; the agent broker's v1: tokens: %w", n, err)
			}
		}
		conv, rew, kept, err := program.RotationWalk(ctx, dbURL, schema, newV, from)
		if err != nil {
			return fmt.Errorf("rotated %d of the server's secrets; the agent broker's half did not finish, nothing of it was changed: %w", n, err)
		}
		agents = fmt.Sprintf(" agent_broker:converted=%d,rewrapped=%d,kept=%d", conv, rew, kept)
		fmt.Printf("the agent broker's tokens: converted %d, rewrapped %d, kept %d\n", conv, rew, kept)
	}
	if again, err := maint.RotateVaultKEK(ctx, st, oldV, newV); err != nil || again != 0 {
		return fmt.Errorf("the server's secrets, checked after the rotation: %d were still under the old KEK (now moved): run -rotate-kek again with the server stopped: %v", again, err)
	}
	fmt.Printf("rotated %d secrets from KEK %q to %q; now point PAM_KEK_*/PAM_MASTER_KEY at the new KEK and restart\n", n, oldKEK.ID(), newKEK.ID())
	// Record the completed rotation in the system-of-record. The secrets are
	// under the new KEK whatever happens here; a missing record is reported.
	if err := st.AppendAudit(ctx, &store.AuditEvent{
		Actor:  "kek-rotation",
		Action: "vault.kek_rotated",
		Detail: fmt.Sprintf("from:%s to:%s secrets:%d%s", oldKEK.ID(), newKEK.ID(), n, agents),
	}); err != nil {
		return fmt.Errorf("rotated %d secrets to the new KEK, but the rotation's record could not be written: %w", n, err)
	}
	recDir := os.Getenv("PAM_RECORDING_DIR")
	if recDir == "" {
		recDir = "recordings" // same default as config.Load
	}
	warnSealedRecordings(recDir, oldKEK.ID())
	return nil
}

// warnSealedRecordings tells the operator, loudly and at the moment it matters,
// that a sealed recording's data key is wrapped inside the FILE by whichever KEK
// was current when it was written — so the old KEK cannot simply be discarded
// after a rotation.
//
// It is a warning rather than a re-wrap on purpose: rewriting a recording's
// header would change the bytes on disk, and the SHA-256 of those exact bytes is
// what the audit trail and the recording hash chain record. Re-wrapping would
// therefore make every archived recording read as "never audited" — destroying
// the tamper evidence the sealing exists to provide, in order to save a key.
// Keeping the old KEK for the retention window is the cheaper, honest trade.
func warnSealedRecordings(dir, oldKEKID string) {
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // no recordings directory yet; nothing to warn about
	}
	sealed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		// OpenInRoot refuses to escape dir even if a name somehow contained a
		// traversal, which os.Open + filepath.Join would happily follow. ReadDir
		// only ever yields base names, so this is belt-and-braces — but it is the
		// belt-and-braces the compiler enforces rather than a comment claiming it.
		f, oerr := os.OpenInRoot(dir, e.Name())
		if oerr != nil {
			continue
		}
		hdr := make([]byte, recording.HeaderLen)
		nRead, _ := io.ReadFull(f, hdr)
		f.Close()
		if nRead == len(hdr) && recording.IsSealed(hdr) {
			sealed++
		}
	}
	if sealed == 0 {
		return
	}
	fmt.Printf(`
WARNING: %d sealed recording(s) in %s still need KEK %q.

A sealed recording carries its own data key wrapped INSIDE THE FILE by the KEK
that was current when it was written, so rotating the KEK does not re-wrap them
and this tool deliberately does not try: rewriting a recording would change its
bytes and invalidate the SHA-256 held in the audit trail and the recording hash
chain, which is the tamper evidence the sealing exists to provide.

Keep the old KEK available for at least as long as you retain these recordings,
or they become permanently unreadable.
`, sealed, dir, oldKEKID)
}

// buildVault constructs the vault from the loaded config: it opens the pluggable
// KEK (local / Vault-Transit / AWS-KMS / PKCS#11) and wraps it. Split out of run
// so the startup sequence reads as a list of steps rather than a wall of KEK
// options.
func buildVault(cfg *config.Config, log *slog.Logger) (*vault.Vault, error) {
	kek, err := vault.NewKEK(vault.KEKOptions{
		Provider:         cfg.KEKProvider,
		MasterKey:        cfg.MasterKey,
		TransitAddr:      cfg.TransitAddr,
		TransitToken:     cfg.TransitToken,
		TransitKey:       cfg.TransitKey,
		AWSRegion:        cfg.AWSRegion,
		AWSKMSKeyID:      cfg.AWSKMSKeyID,
		PKCS11Module:     cfg.PKCS11Module,
		PKCS11Pin:        cfg.PKCS11Pin,
		PKCS11KeyLabel:   cfg.PKCS11KeyLabel,
		PKCS11TokenLabel: cfg.PKCS11TokenLabel,
	})
	if err != nil {
		return nil, err
	}
	log.Info("vault ready", "kek", kek.ID())
	return vault.NewWithKEK(kek), nil
}

// enableAuditChain wires optional tamper-evidence onto the primary audit trail:
// an HMAC key chains every event, and an ed25519 seed additionally signs the
// truncation-detecting checkpoints. Both keys are validated to their exact size —
// fail loud rather than silently run unchained — and the sign seed requires the
// HMAC key (a checkpoint needs a chain). It returns the parsed signing key (nil
// when unconfigured).

// enableKeyedChain keeps the server's keyed chain from before PAMv2's Phase 6
// verifiable: PAM_AUDIT_HMAC_KEY, when set, is the key its rows were written
// under (GET /api/audit/verify, "before"). Nothing is written into it any more.
func enableKeyedChain(cfg *config.Config, st store.Store, log *slog.Logger) error {
	if cfg.AuditHMACKey == "" {
		return nil
	}
	ak, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.AuditHMACKey))
	if err != nil || len(ak) != auditchain.KeySize {
		return fmt.Errorf("PAM_AUDIT_HMAC_KEY must be base64 of %d bytes", auditchain.KeySize)
	}
	st.EnableAuditChain(ak)
	log.Info("the keyed audit chain written before the one trail is verifiable")
	return nil
}

// openTrail chains the audit trail always, with the chain library (PAMv2's
// Phase 6). Its keys are the ones in shared custody under the names the agent
// broker's chain keeps them (audit_hmac_key, audit_sign_seed), so that both
// programs chain with one key; when custody has none yet, PAM_AUDIT_HMAC_KEY
// and PAM_AUDIT_SIGN_SEED seed it if set, and are generated once if not. The
// trail opens with a row naming the head of the keyed chain before it.
func openTrail(ctx context.Context, cfg *config.Config, st store.Store, v *vault.Vault, log *slog.Logger) (*auditchain.Chain, error) {
	// An explicit value is checked before it can seed custody, where a
	// malformed one would stay.
	if s := strings.TrimSpace(cfg.AuditSignSeed); s != "" {
		if _, err := auditchain.ParseSignSeedText(s); err != nil {
			return nil, fmt.Errorf("PAM_AUDIT_SIGN_SEED must be base64 of %d bytes", ed25519.SeedSize)
		}
	}
	keyText, err := trailKey(ctx, st, v, keycustody.NameTrailKey, cfg.AuditHMACKey, auditchain.GenerateKeyText, log)
	if err != nil {
		return nil, err
	}
	key, err := auditchain.ParseKeyText(keyText)
	if err != nil {
		return nil, fmt.Errorf("the audit trail's key in custody: %w", err)
	}
	seedText, err := trailKey(ctx, st, v, keycustody.NameTrailSignSeed, cfg.AuditSignSeed, auditchain.GenerateSignSeedText, log)
	if err != nil {
		return nil, err
	}
	signKey, err := auditchain.ParseSignSeedText(seedText)
	if err != nil {
		return nil, fmt.Errorf("the audit trail's signer in custody: %w", err)
	}
	c, err := auditchain.New(key, signKey, st)
	if err != nil {
		return nil, err
	}
	if err := store.OpenTrail(ctx, st, c); err != nil {
		return nil, err
	}
	if err := store.JoinFrozenChain(ctx, st, c); err != nil {
		return nil, fmt.Errorf("the audit trail: naming the old broker chain's head: %w", err)
	}
	log.Info("the audit trail is chained (GET /api/audit/verify, /api/audit/head)", "signer", auditchain.KeyID(c.PublicKey()))
	return c, nil
}

// trailKey is the value in shared custody under name: the one there, or,
// when there is none, seed (an explicit setting) or a generated one, put there.
func trailKey(ctx context.Context, st store.Store, v *vault.Vault, name, seed string, gen func() (string, error), log *slog.Logger) (string, error) {
	seed = strings.TrimSpace(seed)
	stored, adopted, err := keycustody.Ensure(ctx, st, v, name, "", func() ([]byte, error) {
		if seed != "" {
			return []byte(seed), nil
		}
		s, err := gen()
		return []byte(s), err
	})
	if stored == nil {
		return "", fmt.Errorf("the audit trail's key custody (%s): %w", name, err)
	}
	if !adopted {
		log.Info("the audit trail's key is in shared custody", "name", name)
	}
	return strings.TrimSpace(string(stored)), nil
}

// startSessionBuses wires the three cross-replica buses that share one custody
// key — the kill bus (Phase 34), the live-monitoring relay (Phase 55) and the
// step-up decision bus (Phase 56) — and returns the live Cluster, or nil when
// the shared key is unavailable, which leaves every bus replica-local. Every
// failure is best-effort and logged: single-replica degradation is the designed
// fallback, not an error that should stop startup. The key lives in shared
// custody (KEK-sealed in the store, converged on by every replica, re-wrapped by
// -rotate-kek); it is deliberately not configurable, because the transport has
// no access control and relaying session content without it would put live
// privileged output on a channel any database session can read.
func startSessionBuses(ctx context.Context, st store.Store, v *vault.Vault, log *slog.Logger,
	sessions *session.Registry, liveHub *session.Hub, stepUp *session.StepUp, replicaName string) *session.Cluster {
	startKillBus := func(busKey []byte, audit func(context.Context, string, string)) {
		if err := sessions.StartKillBus(ctx, st, session.KillBusConfig{BusKey: busKey, Audit: audit}); err != nil {
			log.Warn("session kill bus unavailable; kill-switch is replica-local", "err", err)
		}
	}
	busKey, _, bkerr := keycustody.Ensure(ctx, st, v, keycustody.NameLiveBusKey, "", func() ([]byte, error) {
		k := make([]byte, session.LiveBusKeySize)
		if _, rerr := rand.Read(k); rerr != nil {
			return nil, rerr
		}
		return []byte(base64.StdEncoding.EncodeToString(k)), nil
	})
	if bkerr != nil {
		log.Warn("live-bus key custody failed; the kill-switch, session listing and live watch all stay replica-local", "err", bkerr)
		return nil
	}
	relayAudit := func(actx context.Context, action, detail string) {
		if aerr := st.AppendAudit(actx, &store.AuditEvent{
			Actor: "relay", Action: action, Detail: detail, TS: time.Now().UTC(),
		}); aerr != nil {
			log.Error("relay audit append failed", "action", action, "err", aerr)
		}
	}
	rawBusKey, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(busKey)))
	if derr != nil || len(rawBusKey) != session.LiveBusKeySize {
		log.Warn("live-bus key in custody is malformed; session listing and live watch stay replica-local")
		return nil
	}
	var cluster *session.Cluster
	c, cerr := session.StartCluster(ctx, session.ClusterConfig{
		Store: st, Registry: sessions, Hub: liveHub, Replica: replicaName, BusKey: rawBusKey,
		Audit: relayAudit,
	})
	if cerr != nil {
		log.Warn("session live bus unavailable; session listing and live watch are replica-local", "err", cerr)
	} else {
		cluster = c
	}
	// The kill bus shares the key: an unsealed one is a remote session-termination
	// primitive with nothing authenticating it. It and the step-up bus start even
	// if StartCluster failed — they degrade independently.
	startKillBus(rawBusKey, relayAudit)
	if serr := stepUp.StartBus(ctx, st, session.StepUpBusConfig{
		BusKey: rawBusKey, Replica: replicaName, Audit: relayAudit,
	}); serr != nil {
		log.Warn("step-up decision bus unavailable; step-up listing and decisions are replica-local", "err", serr)
	}
	return cluster
}

// fatal prints err to stderr prefixed with "pam-server:" and exits with status 1.
func fatal(err error) {
	fmt.Fprintln(os.Stderr, "pam-server:", err)
	os.Exit(1)
}

// runSplitKey reads the break-glass key from stdin and prints N Shamir shares
// (hex, one per line), of which PAM_BREAK_GLASS_THRESHOLD reconstruct the key.
// Distribute one share to each custodian; the server holds none.
func runSplitKey() error {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	key := []byte(strings.TrimSpace(string(data)))
	if len(key) == 0 {
		return fmt.Errorf("no key on stdin")
	}
	n, err := getenvInt("PAM_BREAK_GLASS_SHARES", 5)
	if err != nil {
		return err
	}
	m, err := getenvInt("PAM_BREAK_GLASS_THRESHOLD", 3)
	if err != nil {
		return err
	}
	shares, err := shamir.Split(key, n, m)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "# %d shares; any %d reconstruct the key. Distribute one per custodian.\n", n, m)
	for _, s := range shares {
		fmt.Println(hex.EncodeToString(s))
	}
	return nil
}

// getenvInt returns the integer value of the named environment variable, or def
// when the variable is unset. A set-but-unparseable value is an error rather
// than a silent fallback to the default: the caller is the -split-key key
// ceremony, and a typo must not quietly produce a share set with a different
// quorum than the operator asked for. (config.Load refuses bad values for the
// same variables the same way when the server starts.)
func getenvInt(key string, def int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer, got %q", key, v)
	}
	return n, nil
}

// buildAuthenticator wires the enabled password identity sources (on-prem AD via
// LDAP and/or Microsoft Entra ID) into a single Authenticator (nil if none), and
// returns the LDAP directory source (for identity reconciliation) when LDAP is
// configured.
func buildAuthenticator(cfg *config.Config, log *slog.Logger) (auth.Authenticator, auth.DirectorySource, *auth.RADIUSAuthenticator, error) {
	var sources []auth.Authenticator
	var directory auth.DirectorySource
	var radiusAuth *auth.RADIUSAuthenticator

	if cfg.LDAPURL != "" {
		ldapAuth, err := auth.NewLDAPAuthenticator(auth.LDAPConfig{
			URL:                cfg.LDAPURL,
			BindDN:             cfg.LDAPBindDN,
			BindPassword:       cfg.LDAPBindPassword,
			BaseDN:             cfg.LDAPBaseDN,
			UserFilter:         cfg.LDAPUserFilter,
			InsecureSkipVerify: cfg.LDAPInsecureSkipVerify,
			GroupRoleMap:       roleMap(cfg.LDAPGroupAdmin, cfg.LDAPGroupUser, cfg.LDAPGroupAuditor, cfg.LDAPGroupApprover),
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("ldap: %w", err)
		}
		sources = append(sources, ldapAuth)
		directory = ldapAuth
		log.Info("active directory login enabled", "url", cfg.LDAPURL, "insecure_skip_verify", cfg.LDAPInsecureSkipVerify)
	}

	if cfg.EntraTenantID != "" {
		entraAuth, err := auth.NewEntraAuthenticator(auth.EntraConfig{
			TenantID:      cfg.EntraTenantID,
			ClientID:      cfg.EntraClientID,
			ClientSecret:  cfg.EntraClientSecret,
			Scope:         cfg.EntraScope,
			AuthorityHost: cfg.EntraAuthorityHost,
			RoleMap:       roleMap(cfg.EntraRoleAdmin, cfg.EntraRoleUser, cfg.EntraRoleAuditor, cfg.EntraRoleApprover),
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("entra: %w", err)
		}
		sources = append(sources, entraAuth)
		log.Info("entra id login enabled", "tenant", cfg.EntraTenantID)
	}

	// RADIUS (Phase 269): in login mode it is the LAST source in the chain —
	// a directory refusal falls through to it, and its Access-Challenge
	// propagates (it is not ErrUnauthorized). In second-factor mode it stays
	// out of the chain; the login handler consults it after the password.
	if cfg.RADIUSAddr != "" {
		var err error
		radiusAuth, err = auth.NewRADIUSAuthenticator(auth.RADIUSConfig{
			Addr: cfg.RADIUSAddr, Secret: cfg.RADIUSSecret, NASIdentifier: cfg.RADIUSNASIdentifier,
			AllowUnprotectedResponses: !cfg.RADIUSRequireMessageAuthenticator,
			DefaultRole:               auth.Role(cfg.RADIUSRole),
			ClassRoleMap:              roleMap(cfg.RADIUSClassAdmin, cfg.RADIUSClassUser, cfg.RADIUSClassAuditor, cfg.RADIUSClassApprover),
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("radius: %w", err)
		}
		if cfg.RADIUSMode == "login" {
			sources = append(sources, radiusAuth)
		}
		log.Info("radius enabled", "addr", cfg.RADIUSAddr, "mode", cfg.RADIUSMode)
		if !cfg.RADIUSRequireMessageAuthenticator {
			log.Warn("PAM_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=false: RADIUS answers without a Message-Authenticator are accepted, and such an answer can be forged by anyone on the network path to the server (CVE-2024-3596); update the server and remove this setting")
		}
	}

	return auth.NewChain(sources...), directory, radiusAuth, nil
}

// buildDirectoryGroups reads the groups a person may ask to be put in for a
// window (PAM_DIRECTORY_GROUPS_FILE, PAMv2's Phase 33) and the directory they
// are changed in: the one people sign in with, bound as the account named for
// writing groups, or as the sign-in's own. With no file, neither.
func buildDirectoryGroups(cfg *config.Config, log *slog.Logger) (*dirgroups.Rules, dirgroups.Directory, error) {
	if cfg.DirectoryGroupsFile == "" {
		return nil, nil, nil
	}
	rules, err := dirgroups.Load(cfg.DirectoryGroupsFile)
	if err != nil {
		return nil, nil, fmt.Errorf("PAM_DIRECTORY_GROUPS_FILE: %w", err)
	}
	ldapAuth, err := auth.NewLDAPAuthenticator(auth.LDAPConfig{
		URL:                cfg.LDAPURL,
		BindDN:             cfg.LDAPBindDN,
		BindPassword:       cfg.LDAPBindPassword,
		BaseDN:             cfg.LDAPBaseDN,
		UserFilter:         cfg.LDAPUserFilter,
		InsecureSkipVerify: cfg.LDAPInsecureSkipVerify,
		GroupRoleMap:       roleMap(cfg.LDAPGroupAdmin, cfg.LDAPGroupUser, cfg.LDAPGroupAuditor, cfg.LDAPGroupApprover),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("PAM_DIRECTORY_GROUPS_FILE: the directory: %w", err)
	}
	names := make([]string, 0, len(rules.List()))
	for _, r := range rules.List() {
		names = append(names, r.Name)
	}
	log.Info("just-in-time directory groups enabled", "groups", strings.Join(names, ","),
		"separate_bind", cfg.DirectoryGroupBindDN != "")
	return rules, ldapAuth.Groups(cfg.DirectoryGroupBindDN, cfg.DirectoryGroupBindPassword), nil
}

// buildOIDC constructs the OIDC provider when PAM_OIDC_ISSUER is set, filling in
// the authorize/token/JWKS endpoints from discovery when not given explicitly.
func buildOIDC(ctx context.Context, cfg *config.Config, log *slog.Logger) (*oidc.Provider, error) {
	if cfg.OIDCIssuer == "" {
		return nil, nil
	}
	authURL, tokenURL, jwksURL := cfg.OIDCAuthURL, cfg.OIDCTokenURL, cfg.OIDCJWKSURL
	if authURL == "" || tokenURL == "" || jwksURL == "" {
		a, t, j, err := oidc.Discover(ctx, nil, cfg.OIDCIssuer)
		if err != nil {
			return nil, fmt.Errorf("oidc discovery: %w", err)
		}
		authURL, tokenURL, jwksURL = a, t, j
	}
	var scopes []string
	if cfg.OIDCScopes != "" {
		scopes = strings.Fields(cfg.OIDCScopes)
	}
	p, err := oidc.NewProvider(oidc.Config{
		Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
		RedirectURL: cfg.OIDCRedirectURL, AuthURL: authURL, TokenURL: tokenURL, JWKSURL: jwksURL,
		Scopes: scopes,
	})
	if err != nil {
		return nil, err
	}
	log.Info("oidc login enabled", "issuer", cfg.OIDCIssuer)
	return p, nil
}

// buildSAML constructs the SAML 2.0 Service Provider when PAM_SAML_SP_URL is set
// (Phase 151) — the same "presence enables" idiom buildOIDC uses. The IdP
// metadata comes from exactly one of PAM_SAML_IDP_METADATA_URL (fetched here,
// the SP's only outbound call) or PAM_SAML_IDP_METADATA_FILE; the optional
// PAM_SAML_SP_KEY_FILE/_CERT_FILE pair turns on AuthnRequest signing and
// encrypted-assertion decryption. Any misconfiguration is a startup (or
// hot-swap) error rather than a first-login surprise.
func buildSAML(ctx context.Context, cfg *config.Config, log *slog.Logger) (*saml.Provider, error) {
	if cfg.SAMLSPURL == "" {
		return nil, nil
	}
	sc := saml.Config{
		RootURL:        cfg.SAMLSPURL,
		EntityID:       cfg.SAMLSPEntityID,
		IDPMetadataURL: cfg.SAMLIDPMetadataURL,
		NameAttr:       cfg.SAMLNameAttr,
	}
	if cfg.SAMLGroupAttr != "" {
		sc.GroupAttrs = splitAndTrim(cfg.SAMLGroupAttr)
	}
	if cfg.SAMLIDPMetadataFile != "" {
		b, err := os.ReadFile(cfg.SAMLIDPMetadataFile) // #nosec G304 -- operator-supplied path from PAM_SAML_IDP_METADATA_FILE (env/IaC-only, never a stored override)
		if err != nil {
			return nil, fmt.Errorf("saml: read idp metadata file: %w", err)
		}
		sc.IDPMetadataXML = b
	}
	if cfg.SAMLSPKeyFile != "" || cfg.SAMLSPCertFile != "" {
		if cfg.SAMLSPKeyFile == "" || cfg.SAMLSPCertFile == "" {
			return nil, fmt.Errorf("saml: PAM_SAML_SP_KEY_FILE and PAM_SAML_SP_CERT_FILE must be set together")
		}
		key, err := os.ReadFile(cfg.SAMLSPKeyFile) // #nosec G304 -- operator-supplied path from PAM_SAML_SP_KEY_FILE (env/IaC-only, never a stored override)
		if err != nil {
			return nil, fmt.Errorf("saml: read sp key file: %w", err)
		}
		cert, err := os.ReadFile(cfg.SAMLSPCertFile) // #nosec G304 -- operator-supplied path from PAM_SAML_SP_CERT_FILE (env/IaC-only, never a stored override)
		if err != nil {
			return nil, fmt.Errorf("saml: read sp certificate file: %w", err)
		}
		sc.SPKeyPEM, sc.SPCertPEM = key, cert
	}
	p, err := saml.New(ctx, sc)
	if err != nil {
		return nil, err
	}
	log.Info("saml login enabled", "sp_entity_id", p.EntityID(), "idp_entity_id", p.IDPEntityID(),
		"acs", p.ACSURL(), "signs_requests", p.SignsRequests())
	return p, nil
}

// buildWebAuthn constructs the WebAuthn relying party when PAM_WEBAUTHN_RP_ID
// is set — the same "presence enables" idiom buildOIDC uses, deliberately
// with no separate boolean flag.
func buildWebAuthn(cfg *config.Config, log *slog.Logger) (*webauthn.WebAuthn, error) {
	if cfg.WebAuthnRPID == "" {
		return nil, nil
	}
	if cfg.WebAuthnRPOrigin == "" {
		return nil, fmt.Errorf("PAM_WEBAUTHN_RP_ID is set but PAM_WEBAUTHN_RP_ORIGIN is not")
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.WebAuthnRPID,
		RPDisplayName: "pamv1",
		RPOrigins:     []string{cfg.WebAuthnRPOrigin},
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}
	log.Info("webauthn login enabled", "rp_id", cfg.WebAuthnRPID, "rp_origin", cfg.WebAuthnRPOrigin)
	return w, nil
}

// roleMap builds a lower-cased key → role map for the four role slots, skipping
// empty entries. Keys are group DNs (LDAP) or app-role/group ids (Entra).
func roleMap(admin, user, auditor, approver string) map[string]auth.Role {
	m := map[string]auth.Role{}
	add := func(key string, role auth.Role) {
		if key != "" {
			m[strings.ToLower(key)] = role
		}
	}
	add(admin, auth.RoleAdmin)
	add(user, auth.RoleUser)
	add(auditor, auth.RoleAuditor)
	add(approver, auth.RoleApprover)
	return m
}

// run loads configuration and starts the server: it builds the vault KEK,
// opens the store (Postgres or the in-memory demo store), wires the identity
// resolver, password authenticators and optional OIDC provider, configures
// alerting and upstream SSH host-key verification, constructs the API/portal
// handler, optionally launches the credential-lifecycle worker and the SSH
// proxy, then serves HTTP(S) until interrupted and shuts down gracefully.
func run() error {
	// Optionally source PAMv1's own bootstrap secrets from CyberArk Conjur
	// (Phase 18) before reading the environment. A no-op unless PAM_CONJUR_URL is
	// set; SOPS/env remains the default. Fail-loud so a configured-but-unreachable
	// Conjur never starts the server with empty secrets.
	conjurClient, conjurFilled, err := conjur.Source(context.Background())
	if err != nil {
		return fmt.Errorf("conjur secret source: %w", err)
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logging.Setup(cfg.LogLevel, cfg.LogFormat)
	log := logging.Component("server")

	v, err := buildVault(cfg, log)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var st store.Store
	if cfg.DatabaseURL == "memory" {
		log.Warn("using ephemeral in-memory store; data is lost on restart (demo mode)")
		st = memstore.New()
	} else {
		st, err = pgstore.Open(ctx, cfg.DatabaseURL)
		if err != nil {
			return fmt.Errorf("connect to postgres: %w", err)
		}
	}
	defer st.Close()

	// The audit trail is chained always (PAMv2's Phase 6): the one trail, with
	// the chain library, under keys both programs share; and
	// PAM_AUDIT_HMAC_KEY, when set, still verifies the keyed chain before it.
	if err := enableKeyedChain(cfg, st, log); err != nil {
		return err
	}
	trail, err := openTrail(ctx, cfg, st, v, log)
	if err != nil {
		return err
	}
	// One signer lineage for the one trail, kept by the server's API and the
	// agent broker alike (PAMv2's Phase 6, step 3b).
	trailSigners := api.TrailSigners(trail, st, v)

	// Evidence on write-once storage (PAMv2's Phase 32): off unless a bucket
	// is named, and then the server does not start against one that does not
	// say it locks. recKeeper stays a nil interface without one.
	evidenceBucket, evidenceKeeper, err := openEvidence(ctx, cfg, log)
	if err != nil {
		return err
	}
	var recKeeper recording.Keeper
	if evidenceKeeper != nil {
		recKeeper = evidenceKeeper
	}

	// Phase 12: overlay DB-persisted configuration onto the env-derived config
	// before building the identity backends and policy-driven components, so
	// stored settings take effect (identity/SSO/policy only; bootstrap/transport
	// stay environment-only). base keeps the pristine env baseline so the hot-swap
	// reconfigure closure can rebuild from env + the current overrides.
	base := *cfg
	if err := applyStoredConfig(ctx, st, v, cfg, log); err != nil {
		return err
	}

	resolver, err := auth.NewResolver(st, cfg.APIKey, cfg.BreakGlassKeyHash)
	if err != nil {
		return err
	}
	resolver.WithProfiles(st) // Phase 12: resolve custom permission profiles
	// The bootstrap key means one thing at every door (PAMv2's Phase 14,
	// finding DM): under PAM_API_KEY_MODE=bootstrap, the default, it mints the
	// first administrator and stops working once one exists, here as at the
	// agent broker's doors, which take the same setting (takeShared).
	if cfg.APIKeyMode == config.APIKeyModeBootstrap {
		resolver.BootstrapOnly(serverBootstrapGate(st))
		log.Info("bootstrap key is bootstrap only: refused at every door once an administrator exists (PAM_API_KEY_MODE=always keeps it)")
	} else {
		log.Warn("PAM_API_KEY_MODE=always: the bootstrap key is a permanent administrator at every door")
	}
	// A portal login's idle timeout (PAMv2's Phase 12): off unless set.
	resolver.WithLoginIdle(time.Duration(cfg.LoginIdleMin) * time.Minute)

	authn, directory, radiusAuth, err := buildAuthenticator(cfg, log)
	if err != nil {
		return err
	}
	groupRules, groupDirectory, err := buildDirectoryGroups(cfg, log)
	if err != nil {
		return err
	}

	oidcProvider, err := buildOIDC(ctx, cfg, log)
	if err != nil {
		return err
	}
	samlProvider, err := buildSAML(ctx, cfg, log)
	if err != nil {
		return err
	}
	webAuthnProvider, err := buildWebAuthn(cfg, log)
	if err != nil {
		return err
	}

	sessions := session.NewRegistry()
	sessions.SetLimits(cfg.MaxSessionsPerUser, cfg.MaxSessionsTotal)
	// Session lifetime (Phase 240): the deployment-wide maximum duration and
	// idle timeout, plus every per-session deadline a grant's expiry or
	// time-frame edge stamps at admission. Replica-local by construction —
	// each replica ends only the sessions it hosts — so no bus is involved.
	sessions.StartLifetimeMonitor(ctx, session.LifetimeConfig{
		MaxDuration: cfg.SessionMaxDuration, IdleTimeout: cfg.SessionIdleTimeout,
		Audit: func(actx context.Context, action, detail string) {
			if aerr := st.AppendAudit(actx, &store.AuditEvent{Actor: "system-lifetime", Action: action, Detail: detail, TS: time.Now().UTC()}); aerr != nil {
				log.Error("lifetime audit append failed", "action", action, "err", aerr)
			}
		},
	})
	maxRecBytes := int64(cfg.MaxRecordingMB) * 1024 * 1024
	liveHub := session.NewHub()
	// Removing a session from the registry ends its live watch streams, so a
	// supervisor's SSE pane reports the end instead of going silent forever.
	sessions.AttachHub(liveHub)
	shares := session.NewShareRegistry() // Phase 116: live session-sharing input mux
	// Phase 153: the ONE live registry of connected outbound-only endpoint
	// agents, shared by the SSH proxy (which registers tunnels and dials
	// through them) and the API (which reports status and kicks on revoke).
	// nil keeps the feature off end to end: the agent login is refused and
	// the routes are not registered.
	// Login banner and session notice (Phase 276), shared by the portal and
	// the SSH proxy; nil when none is configured.
	banners := banner.New(cfg.Banners)
	if banners != nil {
		log.Info("banners configured", "login", banners.Has(banner.Login), "session", banners.Has(banner.Session))
	}
	var endpointAgents *session.EndpointAgents
	// Session probes (Phase 266) are the second kind of endpoint agent and
	// share the switch: the hub reads each probe's rule set (its target's
	// plus the global ones) from the store.
	var probeHub *probe.Hub
	if cfg.EndpointAgentsEnabled {
		endpointAgents = session.NewEndpointAgents()
		probeHub = probe.NewHub(func(ctx context.Context, targetID int64) ([]probe.Rule, error) {
			all, err := st.ListProbeRules(ctx)
			if err != nil {
				return nil, err
			}
			rules := make([]probe.Rule, 0, len(all))
			for _, r := range all {
				if r.TargetID == 0 || r.TargetID == targetID {
					rules = append(rules, probe.Rule{ID: r.ID, Kind: r.Kind, Match: r.Match, Port: r.Port, Proto: r.Proto, Action: r.Action})
				}
			}
			return rules, nil
		}, logging.Component("probe"))
		log.Info("outbound-only endpoint agents and session probes enabled (PAM_ENDPOINT_AGENTS_ENABLED)")
	}
	replicaName, _ := os.Hostname()
	// The step-up coordinator exists before the buses because the decision bus
	// shares their custody key; its guard file is compiled further down with the
	// others.
	stepUp := session.NewStepUp()
	// Cross-replica kill bus (34), live-monitoring relay (55) and step-up decision
	// bus (56) — all sharing one custody key; nil cluster leaves them replica-local.
	cluster := startSessionBuses(ctx, st, v, log, sessions, liveHub, stepUp, replicaName)

	// Command control (Phase 16): compile the deny file, if configured, into ONE
	// guard shared by the SSH proxy, the database proxy and the API server — so the
	// same policy covers every path where a discrete command is visible, including
	// the REST WinRM endpoint and the agent broker's exec tools. Fail-loud on a bad
	// pattern.
	var cmdGuard *cmdguard.Guard
	if cfg.CommandDenyFile != "" {
		if cmdGuard, err = loadGuardFile(cfg.CommandDenyFile, "command deny file", "PAM_COMMAND_DENY_FILE"); err != nil {
			return err
		}
		log.Info("command control enabled", "patterns", cmdGuard.Size())
	}

	// Command allow-list (Phase 131): once configured, narrows every path
	// cmdGuard already covers to ONLY the listed commands — deny still wins
	// when both would match. Same file format, same fail-loud-on-bad-pattern
	// loading as the deny file; a separate *cmdguard.Guard value, not a mode
	// flag on cmdGuard, so a deployment that never sets this stays exactly
	// deny-only.
	var cmdAllowGuard *cmdguard.Guard
	if cfg.CommandAllowFile != "" {
		if cmdAllowGuard, err = loadGuardFile(cfg.CommandAllowFile, "command allow file", "PAM_COMMAND_ALLOW_FILE"); err != nil {
			return err
		}
		log.Info("command allow-list enabled", "patterns", cmdAllowGuard.Size())
	}

	// SFTP path policy (Phase 51): the same regex-denylist engine, matched against
	// file paths instead of commands, so one semantic covers both. Fail-loud on a
	// bad pattern — an operator who configured a path deny and got none would not
	// find out until a file left the building.
	var sftpPathGuard *cmdguard.Guard
	if cfg.SSHSFTPDenyFile != "" {
		if sftpPathGuard, err = loadGuardFile(cfg.SSHSFTPDenyFile, "sftp path deny file", "PAM_SSH_SFTP_DENY_FILE"); err != nil {
			return err
		}
		log.Info("sftp path control enabled", "patterns", sftpPathGuard.Size())
	}

	// SFTP file-transfer policy (Phase 32): the enum was already validated
	// fail-loud by config.Load; parsing again here converts it to the proxy's
	// type through the same parser config validates against, rather than a raw
	// cast that would silently diverge if a mode were ever added to one side
	// and not the other.
	sftpMode, err := proxy.ParseSFTPMode(cfg.SSHSFTPMode)
	if err != nil {
		return fmt.Errorf("PAM_SSH_SFTP: %w", err)
	}

	// SFTP content capture (Phase 59): record the bytes of every file moved over
	// SFTP into per-file artifacts beside the session recordings. The enum was
	// already validated fail-loud by config.Load; parsing again here converts it
	// to the proxy's type and keeps a second line of defense.
	sftpCapture, err := proxy.ParseSFTPCaptureMode(cfg.SSHSFTPCapture)
	if err != nil {
		return fmt.Errorf("PAM_SSH_SFTP_CAPTURE: %w", err)
	}
	if sftpCapture != proxy.SFTPCaptureOff {
		log.Info("sftp content capture enabled", "mode", string(sftpCapture), "max_mb", cfg.SSHSFTPCaptureMaxMB)
	}

	// In-session step-up (Phase 30): SQL statements matching the step-up file pause
	// for a supervisor's live decision. The coordinator (created above, where the
	// decision bus attaches) is shared by the DB proxy (which awaits) and the API
	// (which decides).
	var stepupGuard *cmdguard.Guard
	if cfg.DBStepUpFile != "" {
		if stepupGuard, err = loadGuardFile(cfg.DBStepUpFile, "db step-up file", "PAM_DB_STEPUP_FILE"); err != nil {
			return err
		}
		log.Info("database in-session step-up enabled", "patterns", stepupGuard.Size())
	}

	winrmClient := winrm.Client{HTTPS: cfg.WinRMHTTPS, Insecure: cfg.WinRMInsecure, NTLM: cfg.WinRMNTLM, Timeout: 30 * time.Second}

	alerter := buildAlerter(cfg, log)

	// Upstream SSH host-key verification (shared by the proxy and the rotation
	// connector). Empty PAM_SSH_KNOWN_HOSTS = trust any key (insecure, logged).
	var upstreamHostKey ssh.HostKeyCallback
	if cfg.SSHKnownHosts != "" {
		cb, herr := knownhosts.New(cfg.SSHKnownHosts)
		if herr != nil {
			return fmt.Errorf("ssh known_hosts %q: %w", cfg.SSHKnownHosts, herr)
		}
		upstreamHostKey = cb
		log.Info("upstream SSH host keys pinned", "known_hosts", cfg.SSHKnownHosts)
	}

	brokerAuditKey, brokerSignKey, brokerSignPrevKeys, err := brokerChainKeys(ctx, st, v, cfg, log)
	if err != nil {
		return err
	}

	// Kubernetes broker TLS trust (Phase 155): a pinned CA bundle, or the system
	// roots. Unlike the database proxy's upstream leg there is no trust-any
	// fallback — the Kubernetes API is always TLS and every request carries a
	// bearer token, so verification is ON by default and only
	// PAM_K8S_INSECURE_SKIP_VERIFY (loudly logged) turns it off.
	k8sCfg := k8s.Config{
		InsecureSkipVerify: cfg.K8sInsecureSkipVerify,
		Timeout:            time.Duration(cfg.K8sTimeoutSec) * time.Second,
		MaxBytes:           int64(cfg.K8sMaxResponseKB) * 1024,
	}
	if cfg.K8sCAFile != "" {
		pem, rerr := os.ReadFile(cfg.K8sCAFile) // #nosec G304 -- operator-supplied path from PAM_K8S_CA_FILE (env/IaC-only)
		if rerr != nil {
			return fmt.Errorf("kubernetes ca: %w", rerr)
		}
		if len(pem) == 0 || k8s.ValidateCA(pem) != nil {
			return fmt.Errorf("kubernetes ca: no certificates found in %s", cfg.K8sCAFile)
		}
		k8sCfg.CA = pem
		log.Info("kubernetes api servers verified against a pinned CA bundle", "file", cfg.K8sCAFile)
	}
	if cfg.K8sInsecureSkipVerify {
		log.Warn("kubernetes API server certificates are NOT verified (PAM_K8S_INSECURE_SKIP_VERIFY); the vaulted bearer token is exposed to anyone who can answer for the API server")
	}

	// reconfigure reproduces the hot-swappable RuntimeConfig from the pristine env
	// baseline plus the current DB overrides, so PUT/DELETE /api/config can rebuild
	// the identity backends and operational policy without a restart (Phase 12).
	reconfigure := func(ctx context.Context) (*api.RuntimeConfig, error) {
		c := base
		if err := applyStoredConfig(ctx, st, v, &c, log); err != nil {
			return nil, err
		}
		an, dir, ra, err := buildAuthenticator(&c, log)
		if err != nil {
			return nil, err
		}
		op, err := buildOIDC(ctx, &c, log)
		if err != nil {
			return nil, err
		}
		sp, err := buildSAML(ctx, &c, log)
		if err != nil {
			return nil, err
		}
		return &api.RuntimeConfig{
			Authn:              an,
			Directory:          dir,
			RADIUS:             ra,
			RADIUSSecondFactor: c.RADIUSMode == "second_factor",
			OIDC:               op,
			OIDCRoleMap:        roleMap(c.OIDCRoleAdmin, c.OIDCRoleUser, c.OIDCRoleAuditor, c.OIDCRoleApprover),
			SAML:               sp,
			SAMLRoleMap:        roleMap(c.SAMLRoleAdmin, c.SAMLRoleUser, c.SAMLRoleAuditor, c.SAMLRoleApprover),
			MFARequired:        c.MFARequired,
			RevealDisabled:     c.RevealDisabled,
			RequireTargetGrant: c.RequireTargetGrant,
			ApprovalRequired:   c.RequireApproval,
			ApprovalWindow:     c.ApprovalWindow,
			CheckoutTTL:        c.CheckoutTTL,
			AllowedProtocols:   splitAndTrim(c.AllowedProtocols),
		}, nil
	}

	ticketProvider, err := buildTicketProvider(cfg)
	if err != nil {
		return err
	}
	ticketValidator, err := ticket.New(cfg.TicketPattern, ticketProvider)
	if err != nil {
		return err
	}
	if name := ticketValidator.Provider(); name != "" {
		log.Info("ITSM ticket gate enabled", "provider", name,
			"binds_actor", cfg.TicketBindActor, "enforces_window", cfg.TicketRequireWindow)
	}

	// Connect-time ticket re-check (Phase 60). Resolved to a single value here
	// so every gate — the API, the viewer and the three proxies — is handed the
	// same answer: nil means "validate at request time only", which is the
	// pre-Phase-60 behaviour and the default.
	var ticketRecheck store.TicketChecker
	if cfg.RevalidateTicket && ticketValidator.Enabled() {
		ticketRecheck = ticketValidator
		log.Info("ITSM tickets are re-validated at connect time", "webhook", cfg.TicketValidateURL != "")
	}

	// Live device posture (Phase 133): resolved to a single value here so
	// every gate — the API and the three session proxies — checks the same
	// webhook, the same shared-value idiom as ticketRecheck just above.
	postureAttestor := posture.NewAttestor(cfg.PostureAttestURL)
	if postureAttestor.Enabled() {
		log.Info("device posture checking enabled")
	}

	// On-call attestation (Phase 232): same shared-value idiom as
	// postureAttestor above, resolved once so every gate checks the same
	// webhook.
	oncallAttestor := oncall.NewAttestor(cfg.OnCallAttestURL)
	if oncallAttestor.Enabled() {
		log.Info("on-call checking enabled")
	}

	if cfg.SlackWebhookURL != "" {
		log.Info("Slack chat-ops access-request approval enabled")
	}

	// ICAP file-transfer scanning (Phase 143): resolved once here, same
	// shared-value idiom as postureAttestor above. cfg's own validation
	// already confirmed the URL's shape, so a construction error here would
	// mean the two disagree, not that the deployment is misconfigured.
	icapClient, err := icap.NewClient(cfg.ICAPURL)
	if err != nil {
		return fmt.Errorf("icap client: %w", err)
	}
	if icapClient.Enabled() {
		log.Info("ICAP file-transfer scanning enabled")
	}

	// Zero Standing Privilege (Phase 22): load (or create) the SSH certificate
	// authority when PAM_SSH_CA_KEY is set. Shared by the proxy (which mints
	// short-lived certificates JIT) and the API (which publishes its public key).
	var sshCA *sshca.CertAuthority
	// Where the authority's key lives (PAMv2's Phase 27): in a token or in
	// Vault, it signs there and the process never holds it.
	switch cfg.SSHCAProvider {
	case "pkcs11":
		// The key is found, or made, under the store's leader lock: two
		// replicas starting together against one token make one key between
		// them (FL, the review of 2026-12-16). The lock is tried, so the start
		// asks again for up to a minute while another replica holds it.
		const sshCAKeyLock = int64(0x70616d5f63616b) // "pam_cak"
		lock := func(fn func() error) error {
			for i := 0; i < 60; i++ {
				ran, err := st.WithLeaderLock(ctx, sshCAKeyLock, func(context.Context) error { return fn() })
				if err != nil || ran {
					return err
				}
				time.Sleep(time.Second)
			}
			return errors.New("another replica held the SSH authority's key lock for a minute")
		}
		signer, err := sshca.NewPKCS11Signer(cfg.SSHCAPKCS11Module, cfg.SSHCAPKCS11Pin, cfg.SSHCAPKCS11Token, cfg.SSHCAPKCS11KeyLabel, lock)
		if err != nil {
			return fmt.Errorf("ssh ca (pkcs11): %w", err)
		}
		defer signer.Close()
		sshCA = sshca.New(signer)
		if signer.Made {
			log.Warn("made the SSH certificate authority's key inside the token: targets must be told to trust it", "label", cfg.SSHCAPKCS11KeyLabel, "fingerprint", sshCA.Fingerprint())
		}
	case "vault-transit":
		signer, err := sshca.NewTransitSigner(ctx, cfg.SSHCATransitAddr, cfg.SSHCATransitToken, cfg.SSHCATransitKey)
		if err != nil {
			return fmt.Errorf("ssh ca (vault-transit): %w", err)
		}
		sshCA = sshca.New(signer)
		log.Info("the SSH certificate authority signs in Vault", "key", cfg.SSHCATransitKey, "version", signer.Version())
	}
	if sshCA != nil {
		log.Info("zero standing privilege enabled (SSH certificate authority)", "provider", cfg.SSHCAProvider,
			"fingerprint", sshCA.Fingerprint(), "cert_ttl", cfg.SSHCertTTL.String())
	}
	if cfg.SSHCAKeyPath != "" {
		caPEM, adopted, kerr := keycustody.Ensure(ctx, st, v, keycustody.NameSSHCAKey, cfg.SSHCAKeyPath, sshca.GenerateKeyPEM)
		if caPEM == nil {
			return fmt.Errorf("ssh ca key: %w", kerr)
		}
		if kerr != nil {
			log.Warn("ssh ca key custody", "err", kerr) // mirror failed; the key itself is fine
		}
		sshCA, err = sshca.FromPEM(caPEM)
		if err != nil {
			return fmt.Errorf("ssh ca key: %w", err)
		}
		if adopted {
			log.Info("adopted the cluster's SSH certificate authority from shared custody")
		}
		log.Info("zero standing privilege enabled (SSH certificate authority)",
			"fingerprint", sshCA.Fingerprint(), "cert_ttl", cfg.SSHCertTTL.String())
	}

	// Privileged threat analytics (Phase 23): a behavioral risk scorer over the
	// audit trail. Always available as a read-only endpoint; the background worker
	// runs when PAM_ANALYTICS_INTERVAL_MIN > 0. The off-hours signal is evaluated
	// in the configured timezone (config.Load has already validated it).
	analyticsLoc := time.UTC
	if cfg.AnalyticsTimezone != "" {
		if loc, lerr := time.LoadLocation(cfg.AnalyticsTimezone); lerr == nil {
			analyticsLoc = loc
		}
	}
	// The environment says 0 for "off"; the engine keeps zero for "unset" and
	// takes a negative for off (analytics.Config.SweepLimit).
	sweepLimit := cfg.AnalyticsSweepLimit
	if sweepLimit == 0 {
		sweepLimit = -1
	}
	mintLimit := cfg.AnalyticsMintLimit
	if mintLimit == 0 {
		mintLimit = -1
	}
	analyticsEngine := analytics.New(analytics.Config{
		BusinessStart: cfg.AnalyticsBusinessStart,
		BusinessEnd:   cfg.AnalyticsBusinessEnd,
		Location:      analyticsLoc,
		SweepLimit:    sweepLimit,
		MintLimit:     mintLimit,
	})

	if cfg.AppSecretsEnabled {
		log.Warn("application-secrets API enabled (Conjur-style secret delivery to apps); front it with TLS")
	}
	// Workload identity for applications (Phase 303): config.Load has already
	// required https, an audience and the app-secrets API itself.
	var appOIDC *api.AppOIDC
	if cfg.AppOIDCIssuer != "" {
		appOIDC = &api.AppOIDC{Issuer: cfg.AppOIDCIssuer, Audience: cfg.AppOIDCAudience, JWKSURL: cfg.AppOIDCJWKSURL}
		log.Info("applications may authenticate with OIDC workload tokens", "issuer", cfg.AppOIDCIssuer, "audience", cfg.AppOIDCAudience)
	}

	// The agent broker, run in this process when its policy file is set
	// (PAMv2's Phase 5): its configuration first, so that its console can be
	// mounted on this listener (Phase 7).
	agentCfg, err := agentBrokerConfig(cfg)
	if err != nil {
		return err
	}
	var agents *agentsMount
	var agentsHTTP http.Handler
	var endLogin func(context.Context, int64) string
	if agentCfg != nil {
		agents = &agentsMount{}
		agentsHTTP, endLogin = agents, agents.endLogin
	}
	// Sign-in by client certificate (PAMv2's Phase 19): with no client CA
	// named, no client is ever asked for a certificate.
	var clientCert *clientcert.Verifier
	if cfg.ClientCAFile != "" {
		if clientCert, err = clientcert.New(cfg.ClientCAFile, cfg.ClientCRLFile, cfg.ClientCertName); err != nil {
			return err
		}
		log.Info("client certificates sign people in", "crl", cfg.ClientCRLFile != "", "name", cfg.ClientCertName, "second_factor", cfg.ClientCertMFA, "header", cfg.ClientCertHeader != "")
	}
	clientCertProxies, err := clientcert.ParseProxies(cfg.ClientCertProxies) // checked by config.Load
	if err != nil {
		return err
	}
	// Rotation notices (PAMv2's Phase 26): the hosts the operator named, and
	// the authorities a receiver's certificate must chain to.
	var noticeRoots *x509.CertPool
	if cfg.RotationNoticeCA != "" {
		pem, err := os.ReadFile(cfg.RotationNoticeCA) // #nosec G304 -- the operator's PAM_ROTATION_NOTICE_CA
		if err != nil {
			return fmt.Errorf("PAM_ROTATION_NOTICE_CA: %w", err)
		}
		noticeRoots = x509.NewCertPool()
		if !noticeRoots.AppendCertsFromPEM(pem) {
			return errors.New("PAM_ROTATION_NOTICE_CA holds no certificate")
		}
	}
	rotationSender := rotationnotice.NewSender(rotationnotice.ParseHosts(cfg.RotationNoticeHosts), noticeRoots, 10*time.Second)
	if rotationSender.Enabled() {
		log.Info("rotation notices on", "hosts", cfg.RotationNoticeHosts, "ca", cfg.RotationNoticeCA != "")
	}
	apiDBUpstreamTLS, err := databaseUpstreamTLS(cfg)
	if err != nil {
		return err
	}
	handler, err := api.New(st, v, resolver, authn, api.Options{
		Sessions:                sessions,
		Live:                    liveHub,
		Shares:                  shares,
		ShareInviteTTL:          cfg.ShareInviteTTL,
		ShareGuestSessionTTL:    cfg.ShareGuestSessionTTL,
		ApprovalInviteTTL:       cfg.ApprovalInviteTTL,
		SlackWebhookURL:         cfg.SlackWebhookURL,
		SlackSigningSecret:      cfg.SlackSigningSecret,
		ShareSMTPAddr:           cfg.AlertEmailSMTP,
		ShareSMTPFrom:           cfg.AlertEmailFrom,
		ShareSMTPUser:           cfg.AlertEmailUser,
		ShareSMTPPass:           cfg.AlertEmailPass,
		DigestTo:                splitAndTrim(cfg.ReportDigestTo),
		DigestHour:              cfg.ReportDigestHour,
		TelnetEnabled:           cfg.TelnetEnabled,
		ICAP:                    icapClient,
		ICAPDesktop:             cfg.ICAPDesktop,
		ICAPDesktopMaxBytes:     cfg.ICAPDesktopMaxMB << 20,
		Cluster:                 cluster,
		StepUp:                  stepUp,
		SSHHostKeyCallback:      upstreamHostKey,
		DBUpstreamTLS:           apiDBUpstreamTLS,
		WebPublicURL:            cfg.WebPublicURL,
		MFARequired:             cfg.MFARequired,
		SessionMFA:              cfg.SessionMFA,
		RequireConnectReason:    cfg.RequireConnectReason,
		BuildVersion:            version,
		BuildCommit:             commit,
		RecordingDir:            cfg.RecordingDir,
		RequireRecording:        cfg.RequireRecording,
		EncryptRecordings:       cfg.EncryptRecordings,
		OpaqueRecordingNames:    cfg.OpaqueRecordingNames,
		MaxRecordingBytes:       maxRecBytes,
		RDPClipboardAudit:       cfg.RDPClipboardAudit,
		WinRM:                   winrmClient,
		OIDC:                    oidcProvider,
		WebAuthn:                webAuthnProvider,
		OIDCRoleMap:             roleMap(cfg.OIDCRoleAdmin, cfg.OIDCRoleUser, cfg.OIDCRoleAuditor, cfg.OIDCRoleApprover),
		SAML:                    samlProvider,
		SAMLRoleMap:             roleMap(cfg.SAMLRoleAdmin, cfg.SAMLRoleUser, cfg.SAMLRoleAuditor, cfg.SAMLRoleApprover),
		PortalURL:               cfg.PortalURL,
		GuacdAddr:               cfg.GuacdAddr,
		DoubleLockMinLength:     cfg.DoubleLockMinLength,
		GuacdRecordingPath:      cfg.GuacdRecordingPath,
		GuacdRDPSecurity:        cfg.GuacdRDPSecurity,
		GuacdIgnoreCert:         cfg.GuacdIgnoreCert,
		RDPClipboard:            cfg.RDPClipboard,
		AuthRatePerMin:          cfg.AuthRatePerMin,
		CommandGuard:            cmdGuard,
		CommandAllowGuard:       cmdAllowGuard,
		TrustedProxyHops:        cfg.TrustedProxyHops,
		SourceAllowlist:         cfg.SourceAllowlist,
		RevealDisabled:          cfg.RevealDisabled,
		RequireTargetGrant:      cfg.RequireTargetGrant,
		BreakGlassThreshold:     cfg.BreakGlassThreshold,
		BreakGlassTTL:           cfg.BreakGlassTTL,
		Alerter:                 alerter,
		RequireApproval:         cfg.RequireApproval,
		ApprovalWindow:          cfg.ApprovalWindow,
		ApprovalTimeout:         cfg.ApprovalTimeout,
		ApprovalCommentRequired: cfg.ApprovalCommentRequired,
		TicketValidator:         ticketValidator,
		RequireTicket:           cfg.RequireTicket,
		RevalidateTicket:        cfg.RevalidateTicket,
		ApprovalsRequired:       cfg.ApprovalsRequired,
		RequireReason:           cfg.RequireReason,
		OneTimeAccess:           cfg.OneTimeAccess,
		AirGap:                  cfg.AirGap,
		CheckoutTTL:             cfg.CheckoutTTL,
		UserTokenTTL:            cfg.UserTokenTTL,
		PersonalTokenMaxDays:    cfg.PersonalTokenMaxDays,
		LoginTTL:                time.Duration(cfg.LoginTTLHours) * time.Hour,
		MFARescueFourEyes:       cfg.MFARescueFourEyes,
		SSHKeyRemoval:           cfg.SSHKeyRemoval,
		DeletedKeepDays:         cfg.DeletedKeepDays,
		MFARememberWindow:       time.Duration(cfg.MFARememberMin) * time.Minute,
		CheckoutMaxExtend:       cfg.CheckoutMaxExtend,
		AllowedProtocols:        splitAndTrim(cfg.AllowedProtocols),
		Directory:               directory,
		Banners:                 banners,
		RDPDrive:                cfg.RDPDrive,
		RDPPrinter:              cfg.RDPPrinter,
		RDPAudio:                cfg.RDPAudio,
		RDPAudioIn:              cfg.RDPAudioIn,
		RADIUS:                  radiusAuth,
		RADIUSSecondFactor:      cfg.RADIUSMode == "second_factor",
		Reconfigure:             reconfigure,
		AuditTrail:              trail,
		AuditSigners:            trailSigners,
		CheckpointDir:           cfg.AuditCheckpointDir,
		Evidence:                evidenceBucket,
		RecordingKeeper:         recKeeper,
		RotationNotices:         rotationSender,
		DirectoryGroups:         groupRules,
		GroupDirectory:          groupDirectory,
		AgentBroker:             agentsHTTP,
		EndLogin:                endLogin,
		BrokerAuditKey:          brokerAuditKey,
		BrokerAuditSignKey:      brokerSignKey,
		AgentBrokerURL:          cfg.AgentBrokerURL,
		BrokerAuditSignPrevKeys: brokerSignPrevKeys,
		CertRemindDays:          cfg.CertRemindDays,
		PasswordPolicy: rotate.PasswordPolicy{
			MinLength: cfg.PasswordMinLength, MinLower: cfg.PasswordMinLower,
			MinUpper: cfg.PasswordMinUpper, MinDigit: cfg.PasswordMinDigit, MinSymbol: cfg.PasswordMinSymbol,
		},
		PasswordHistoryCount:      cfg.PasswordHistoryCount,
		RotatePrevalidate:         cfg.RotatePrevalidate,
		SecretVersions:            cfg.SecretVersions,
		CredentialFileMaxKB:       cfg.CredentialFileMaxKB,
		ExtensionTokenTTL:         time.Duration(cfg.ExtensionTokenTTLHours) * time.Hour,
		CA:                        sshCA,
		SSHOperatorCertTTL:        cfg.SSHOperatorCertTTL,
		VendorAttestor:            vendor.NewAttestor(cfg.VendorAttestURL),
		PostureAttestor:           postureAttestor,
		OnCallAttestor:            oncallAttestor,
		DeviceHeader:              cfg.DeviceHeader,
		ClientCert:                clientCert,
		ClientCertHeader:          cfg.ClientCertHeader,
		ClientCertProxies:         clientCertProxies,
		ClientCertMFA:             cfg.ClientCertMFA,
		Analytics:                 analyticsEngine,
		AnalyticsWindow:           cfg.AnalyticsWindow,
		AnalyticsAutoKill:         cfg.AnalyticsAutoKill,
		AnalyticsBaseline:         time.Duration(cfg.AnalyticsBaselineDays) * 24 * time.Hour,
		AnalyticsAutoStepUp:       cfg.AnalyticsAutoStepUp,
		AppSecretsEnabled:         cfg.AppSecretsEnabled,
		AppOIDC:                   appOIDC,
		ScimEnabled:               cfg.ScimEnabled,
		EndpointAgents:            endpointAgents,
		ProbeHub:                  probeHub,
		K8s:                       k8sCfg,
		K8sExecSessions:           cfg.K8sExecSessions,
		SessionForensics:          cfg.SessionForensics,
		SessionForensicsMaxEvents: cfg.SessionForensicsMaxEvents,
		SessionForensicsTimeout:   time.Duration(cfg.SessionForensicsTimeoutSec) * time.Second,
	})
	if err != nil {
		return err
	}
	if cfg.MFARequired {
		log.Info("MFA is required for password logins")
	}

	if cfg.RotateInterval > 0 {
		go handler.RunLifecycleWorker(ctx, api.RotationPolicy{
			Interval: cfg.RotateInterval,
			MaxAge:   cfg.RotateMaxAge,
		})
	}
	// Unconditional: expired login sessions accumulate in every deployment, with
	// or without the agent broker, and this loop is what bounds them. It was
	// previously started only when a broker policy file was configured, which
	// meant the common deployment had no garbage collection at all.
	go handler.RunGC(ctx)
	// Recurring certification campaigns (Phase 68). Started unconditionally and
	// with no interval to configure: it does nothing at all until somebody makes
	// a campaign recurring, and a recertification schedule that only runs when a
	// second environment variable was also remembered is a control that lapses
	// exactly where it matters. The leader lock keeps N replicas to one spawn.
	go handler.RunCampaignScheduler(ctx)
	// Recurring access requests (Phase 120) — same reasoning as the campaign
	// scheduler above, its own worker: unconditional, no interval to
	// configure, does nothing until a request is filed with recur_days set.
	go handler.RunAccessRequestScheduler(ctx)
	// Grant expiry (Phase 240): expired target grants and safe memberships are
	// deleted and audited; same unconditional shape as the two above.
	go handler.RunGrantExpirySweeper(ctx)
	// What was deleted and is past its date (PAMv2's Phase 37); unconditional,
	// because turning the setting off moves no date already given.
	go handler.RunDeletedSweeper(ctx)
	// The daily report digest (Phase 277); a no-op without PAM_REPORT_DIGEST_TO.
	go handler.RunDigestWorker(ctx)
	// Runtime secret refresh (Phase 78, rebuilt in Phase 80). Opt-in, and NOT
	// leader-locked: every replica holds its own copy of these comparison values,
	// so every replica has to re-read them itself — a leader-only refresh would
	// leave the rest of the cluster authenticating against the retired key.
	if err := startSecretRefresh(ctx, cfg, conjurClient, conjurFilled, resolver, st, handler, alerter, log); err != nil {
		return err
	}
	if cfg.AnalyticsInterval > 0 {
		go handler.RunAnalyticsWorker(ctx, cfg.AnalyticsInterval)
	}
	if cfg.VendorSweepInterval > 0 {
		go handler.RunVendorSweeper(ctx, cfg.VendorSweepInterval)
	}
	// The escrow export (PAMv2's Phase 20): with no recipient, nothing.
	if cfg.EscrowRecipientFile != "" {
		raw, err := os.ReadFile(cfg.EscrowRecipientFile) // #nosec G304 -- the operator's PAM_ESCROW_RECIPIENT_FILE
		if err != nil {
			return fmt.Errorf("PAM_ESCROW_RECIPIENT_FILE: %w", err)
		}
		recipient, err := escrow.ParseRecipient(raw)
		if err != nil {
			return fmt.Errorf("PAM_ESCROW_RECIPIENT_FILE: %w", err)
		}
		exclude := escrow.ParseExclude(cfg.EscrowExclude)
		go handler.RunEscrowWorker(ctx, api.EscrowPolicy{Recipient: recipient, Dir: cfg.EscrowDir,
			Interval: time.Duration(cfg.EscrowIntervalHours) * time.Hour, Exclude: exclude})
	}
	// Standing SSH keys (PAMv2's Phase 28): with no interval, no scan.
	go handler.RunSSHKeyScanWorker(ctx, time.Duration(cfg.SSHKeyScanIntervalHours)*time.Hour)
	// Rotation notices (PAMv2's Phase 26): sent as they come due, by one
	// replica; with no subscription there is none.
	go handler.RunRotationNoticeWorker(ctx, 15*time.Second)
	// Recordings the evidence bucket keeps (PAMv2's Phase 32): sent as they
	// finish, and what cannot be sent is on record.
	if evidenceKeeper != nil {
		evidenceKeeper.OnFail(handler.RecordingNotKept)
		go evidenceKeeper.Run(ctx)
		// What the keeper could not send, the sweep does: at start and every
		// ten minutes, on one replica.
		go handler.RunRecordingSweep(ctx, 10*time.Minute)
	}
	// Just-in-time directory groups (PAMv2's Phase 33): with no group
	// named, nothing is changed and only a warning is said, when PAMv2 still
	// holds somebody in a group from before.
	go handler.RunDirectoryGroupWorker(ctx, time.Duration(cfg.DirectoryGroupReconcileMin)*time.Minute)
	// MySQL accounts made per session and per call (PAMv2's Phase 34): those
	// nobody alive holds, dropped by one replica; with none recorded, none.
	go handler.RunMySQLAccountSweep(ctx, time.Minute)
	// Audit checkpoints (PAMv2's Phase 25): with no directory and no evidence
	// bucket that keeps them (Phase 32), nothing.
	if cfg.AuditCheckpointDir != "" || evidenceBucket.Keeps(worm.Checkpoints) {
		go handler.RunCheckpointWorker(ctx, api.CheckpointPolicy{Dir: cfg.AuditCheckpointDir,
			Interval: time.Duration(cfg.AuditCheckpointIntervalMin) * time.Minute})
	}
	// Retention (Phase 36): prune aged recordings and audit rows.
	go handler.RunRetentionWorker(ctx, time.Duration(cfg.RetentionIntervalHours)*time.Hour, api.RetentionPolicy{
		RecordingDays: cfg.RecordingRetentionDays,
		AuditDays:     cfg.AuditRetentionDays,
		AuditChained:  true, // the one trail is chained always (PAMv2's Phase 6): cut only behind an archive and a signed anchor (Phase 17)
		ArchiveDir:    cfg.RetentionArchiveDir,
	})
	// errc receives the first fatal listener error (HTTP or SSH proxy); either
	// aborts startup loudly instead of running half a control plane.
	errc := make(chan error, 1)

	// Post-session rotation (PAM_ROTATE_AFTER_SESSION) is one hook, shared by
	// every session proxy; nil leaves rotation off.
	var onSessionEnd func(int64)
	if cfg.RotateAfterSession {
		onSessionEnd = func(credID int64) { handler.RotateCredentialByID(context.Background(), credID) }
	}

	// proxyDone closes when the SSH proxy has fully drained; shutdown waits on it
	// so in-flight sessions' closing audit events and recordings are flushed
	// before the process (and the store) exits. Closed immediately when the proxy
	// is disabled so the shutdown wait is a no-op.
	proxyDone := make(chan struct{})
	if cfg.SSHAddr == "off" {
		close(proxyDone)
	}
	// mssqlProxyDone mirrors dbProxyDone for the SQL Server proxy (Phase 53).
	mssqlProxyDone := make(chan struct{})
	if cfg.MSSQLAddr == "off" {
		close(mssqlProxyDone)
	}
	// webProxyDone, for the web session listener (PAMv2's Phase 30).
	webProxyDone := make(chan struct{})
	if cfg.WebAddr == "off" {
		close(webProxyDone)
	}
	// mysqlProxyDone mirrors it for the MySQL gateway (PAMv2's Phase 29).
	mysqlProxyDone := make(chan struct{})
	if cfg.MySQLAddr == "off" {
		close(mysqlProxyDone)
	}
	// dbProxyDone mirrors proxyDone for the PostgreSQL session proxy (Phase 15).
	dbProxyDone := make(chan struct{})
	if cfg.DBAddr == "off" {
		close(dbProxyDone)
	}
	// agentBrokerDone closes when the agent broker, run in this process since
	// PAMv2's Phase 5, has stopped; at once when it is not run.
	agentBrokerDone := make(chan struct{})
	// The SIEM stream (Phase 35): one over the one trail (PAMv2's Phase 6), set
	// by the server's settings or by the agent broker's when it runs here.
	stream, err := oneStream(ctx, cfg, agentCfg, st, alerter, log)
	if err != nil {
		return fmt.Errorf("the SIEM stream: %w", err)
	}
	if stream != nil {
		go stream.Run(ctx)
	}
	if agentCfg == nil {
		close(agentBrokerDone)
	} else {
		serveProxy(ctx, "agent broker", func(ctx context.Context) error {
			return program.Run(ctx, agentCfg, program.Options{
				Version: version + " (" + commit + ")", ListenAddr: cfg.AgentBrokerListenAddr,
				Log: log.With("program", "agent-broker"), ServerDoor: handler.AgentDoor(), Inventory: st,
				CertificateStill: handler.CertificateStill,
				Trail:            trailSigners, SIEM: stream, Mount: agents.set, Logins: agents.setLogins, DeletedKeepDays: cfg.DeletedKeepDays, CommandAllow: cmdAllowGuard,
				LoginIdle: time.Duration(cfg.LoginIdleMin) * time.Minute,
				// One engine scores people and agents (PAMv2's Phase 13).
				RiskEngine:     analyticsEngine,
				RiskEvents:     st.ExportAuditActor,
				ServerInsights: handler.Insights(),
				ServerGroups:   handler.ChangeUserGroups,
			})
		}, agentBrokerDone, errc, log)
	}
	if cfg.SSHAddr != "off" {
		// Shared custody (Phase 42): every replica ends up serving the SAME host key,
		// so an operator hitting a different pod does not get a host-key-changed
		// warning that is indistinguishable from a MITM.
		hostPEM, adopted, kerr := keycustody.Ensure(ctx, st, v, keycustody.NameSSHHostKey, cfg.SSHHostKeyPath, proxy.GenerateHostKeyPEM)
		if hostPEM == nil {
			return fmt.Errorf("ssh host key: %w", kerr)
		}
		if kerr != nil {
			log.Warn("ssh host key custody", "err", kerr)
		}
		hostKey, err := proxy.HostKeyFromPEM(hostPEM)
		if err != nil {
			return fmt.Errorf("ssh host key: %w", err)
		}
		if adopted {
			log.Info("adopted the cluster's SSH host key from shared custody")
		}
		if onSessionEnd != nil {
			log.Info("post-session credential rotation enabled")
		}
		// Post-session forensic reconstruction (Phase 157). Wired only when
		// enabled, so a deployment that has not opted in has no hook at all
		// rather than a hook that returns early.
		var onForensics func(proxy.SessionForensics)
		if cfg.SessionForensics {
			onForensics = func(f proxy.SessionForensics) {
				handler.CollectSessionForensics(context.Background(), api.SessionForensicsRequest{
					TargetID: f.TargetID, CredentialID: f.CredentialID, Actor: f.Actor,
					SessionID: f.SessionID, Started: f.Started, Ended: f.Ended,
				})
			}
			log.Info("post-session forensic reconstruction enabled (PAM_SESSION_FORENSICS)",
				"max_events", cfg.SessionForensicsMaxEvents, "timeout_sec", cfg.SessionForensicsTimeoutSec)
		}
		var proxyWinRM winrm.Runner
		if cfg.ProxyWinRM {
			proxyWinRM = winrmClient
			log.Info("interactive WinRM shell through the proxy enabled")
		}
		var jump *proxy.JumpConfig
		if cfg.SSHJumpHost != "" {
			keyPEM, jerr := os.ReadFile(cfg.SSHJumpKey)
			if jerr != nil {
				return fmt.Errorf("ssh jump key %q: %w", cfg.SSHJumpKey, jerr)
			}
			jump = &proxy.JumpConfig{Addr: cfg.SSHJumpHost, User: cfg.SSHJumpUser, KeyPEM: string(keyPEM), HostKey: upstreamHostKey}
		}
		px, err := proxy.New(st, v, resolver, proxy.Config{
			PublicKeyLogin:       cfg.ProxyPublicKeyLogin,
			HostKey:              hostKey,
			RecordingDir:         cfg.RecordingDir,
			Keeper:               recKeeper,
			Sessions:             sessions,
			RequireApproval:      cfg.RequireApproval,
			SessionMFA:           cfg.SessionMFA,
			RequireReason:        cfg.RequireConnectReason,
			SourceAllowlist:      cfg.SourceAllowlist,
			RequireTargetGrant:   cfg.RequireTargetGrant,
			UpstreamHostKey:      upstreamHostKey,
			OnSessionEnd:         onSessionEnd,
			OnSessionForensics:   onForensics,
			OnBreakGlass:         handler.NoteBreakGlassSignal,
			AllowedProtocols:     splitAndTrim(cfg.AllowedProtocols),
			WinRMRunner:          proxyWinRM,
			Jump:                 jump,
			RequireRecording:     cfg.RequireRecording,
			RequireSupervision:   cfg.RequireSupervision,
			SupervisionTimeout:   cfg.SupervisionTimeout,
			CommandGuard:         cmdGuard,
			CommandAllowGuard:    cmdAllowGuard,
			Live:                 liveHub,
			Shares:               shares,
			EndpointAgents:       endpointAgents,
			ProbeHub:             probeHub,
			HostKeyCheck:         cfg.SSHHostKeyCheck,
			TelnetEnabled:        cfg.TelnetEnabled,
			Banners:              banners,
			Alerter:              alerter,
			CA:                   sshCA,
			CertTTL:              cfg.SSHCertTTL,
			AuthRatePerMin:       cfg.ProxyAuthRatePerMin,
			MaxRecordingBytes:    maxRecBytes,
			EncryptRecordings:    cfg.EncryptRecordings,
			OpaqueRecordingNames: cfg.OpaqueRecordingNames,
			SFTPMode:             sftpMode,
			SFTPPathGuard:        sftpPathGuard,
			TicketCheck:          ticketRecheck,
			PostureAttestor:      postureAttestor,
			OnCallAttestor:       oncallAttestor,
			SFTPCapture:          sftpCapture,
			SFTPCaptureMaxBytes:  int64(cfg.SSHSFTPCaptureMaxMB) * 1024 * 1024,
			PortForward:          cfg.SSHPortForward,
			TCPCapture:           cfg.TCPCapture,
			TCPCaptureMaxBytes:   int64(cfg.TCPCaptureMaxMB) << 20,
			K8sExec:              cfg.K8sExecSessions,
			K8s:                  k8sCfg,
			ICAPClient:           icapClient,
		})
		if err != nil {
			return err
		}
		// The in-portal terminal (Phase 254) is an SSH client of this proxy on
		// the operator's behalf: it needs the proxy's loopback address and host
		// key, which exist only now. A proxy bound to one non-loopback address
		// is not reachable as "the proxy on this machine", so the terminal stays
		// off and says so.
		if dial := api.LoopbackDialAddr(cfg.SSHAddr); dial != "" {
			handler.SetSSHProxy(dial, hostKey.PublicKey())
		} else {
			log.Warn("in-portal terminal disabled: PAM_SSH_ADDR is not reachable on loopback", "addr", cfg.SSHAddr)
		}
		serveProxy(ctx, "ssh proxy", func(ctx context.Context) error { return px.ListenAndServe(ctx, cfg.SSHAddr) }, proxyDone, errc, log)
	}

	// Database session proxies (Phase 15 PostgreSQL, Phase 53 SQL Server). Both
	// legs' TLS is built ONCE here and shared: two independent parses of the same
	// certificate and CA bundle could disagree, and an operator reasonably
	// expects one database TLS posture, not one per protocol.
	var dbClientTLS, dbUpstreamTLS *tls.Config
	if cfg.DBAddr != "off" || cfg.MSSQLAddr != "off" || cfg.MySQLAddr != "off" {
		if cfg.TLSCert != "" && cfg.TLSKey != "" {
			cert, cerr := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
			if cerr != nil {
				return fmt.Errorf("db proxy tls: %w", cerr)
			}
			dbClientTLS = fips.TLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
		}
		if cfg.RequireDBClientTLS && dbClientTLS == nil {
			return errors.New("PAM_REQUIRE_DB_CLIENT_TLS is set but no TLS is configured for the database proxy operator leg; set PAM_TLS_CERT and PAM_TLS_KEY")
		}
		dbUpstreamTLS = apiDBUpstreamTLS
	}

	// The PostgreSQL and SQL Server listeners take one configuration: the same
	// gates, guards, recording and live hub. MSSQLConfig is a conversion of the
	// same value, so a setting cannot reach one listener and not the other.
	sqlProxyCfg := proxy.DBConfig{
		RecordingDir:         cfg.RecordingDir,
		Keeper:               recKeeper,
		Alerter:              alerter,
		Sessions:             sessions,
		RequireApproval:      cfg.RequireApproval,
		SessionMFA:           cfg.SessionMFA,
		RequireReason:        cfg.RequireConnectReason,
		SourceAllowlist:      cfg.SourceAllowlist,
		RequireTargetGrant:   cfg.RequireTargetGrant,
		TicketCheck:          ticketRecheck,
		PostureAttestor:      postureAttestor,
		OnCallAttestor:       oncallAttestor,
		AllowedProtocols:     splitAndTrim(cfg.AllowedProtocols),
		RequireRecording:     cfg.RequireRecording,
		ClientTLS:            dbClientTLS,
		OnSessionEnd:         onSessionEnd,
		OnBreakGlass:         handler.NoteBreakGlassSignal,
		CommandGuard:         cmdGuard,
		CommandAllowGuard:    cmdAllowGuard,
		Live:                 liveHub,
		AuthRatePerMin:       cfg.ProxyAuthRatePerMin,
		MaxRecordingBytes:    maxRecBytes,
		EncryptRecordings:    cfg.EncryptRecordings,
		OpaqueRecordingNames: cfg.OpaqueRecordingNames,
		UpstreamTLS:          dbUpstreamTLS,
		StepUpGuard:          stepupGuard,
		StepUp:               stepUp,
		StepUpTTL:            cfg.DBStepUpTTL,
	}

	// PostgreSQL session proxy (Phase 15): brokers postgres targets with JIT
	// credential injection and per-statement query audit, on its own listener.
	if cfg.DBAddr != "off" {
		dbx, err := proxy.NewDB(st, v, resolver, sqlProxyCfg)
		if err != nil {
			return err
		}
		serveProxy(ctx, "database proxy", func(ctx context.Context) error { return dbx.ListenAndServe(ctx, cfg.DBAddr) }, dbProxyDone, errc, log)
	}

	// SQL Server session proxy (Phase 53): the TDS sibling of the PostgreSQL
	// listener above — same gates, same guards, same recording and live hub, a
	// different wire protocol.
	if cfg.MSSQLAddr != "off" {
		mx, err := proxy.NewMSSQL(st, v, resolver, proxy.MSSQLConfig(sqlProxyCfg))
		if err != nil {
			return err
		}
		serveProxy(ctx, "sql server proxy", func(ctx context.Context) error { return mx.ListenAndServe(ctx, cfg.MSSQLAddr) }, mssqlProxyDone, errc, log)
	}

	// MySQL session gateway (PAMv2's Phase 29): the same gates, guards,
	// recording and live hub again, a third wire protocol.
	if cfg.MySQLAddr != "off" {
		my, err := proxy.NewMySQL(st, v, resolver, proxy.MySQLConfig(sqlProxyCfg))
		if err != nil {
			return err
		}
		serveProxy(ctx, "mysql proxy", func(ctx context.Context) error { return my.ListenAndServe(ctx, cfg.MySQLAddr) }, mysqlProxyDone, errc, log)
	}

	// Web sessions to self-hosted consoles (PAMv2's Phase 30): the same
	// gates, guards, recording and live hub; the consoles' certificates
	// verified by PAM_WEB_UPSTREAM_CA / _TLS_VERIFY.
	if cfg.WebAddr != "off" {
		webCfg := proxy.WebConfig(sqlProxyCfg)
		if webCfg.ClientTLS == nil {
			cert, cerr := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
			if cerr != nil {
				return fmt.Errorf("web listener tls: %w", cerr)
			}
			webCfg.ClientTLS = fips.TLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
		}
		webUp, err := upstreamTLSFrom(cfg.WebUpstreamCA, cfg.WebUpstreamTLSVerify)
		if err != nil {
			return fmt.Errorf("web upstream ca: %w", err)
		}
		webCfg.UpstreamTLS = webUp
		wx, err := proxy.NewWeb(st, v, resolver, webCfg)
		if err != nil {
			return err
		}
		serveProxy(ctx, "web session listener", func(ctx context.Context) error { return wx.ListenAndServe(ctx, cfg.WebAddr) }, webProxyDone, errc, log)
	}

	return serveAndShutDown(ctx, stop, cfg, handler, clientCert, log, errc, []proxyDrain{
		{"ssh proxy", proxyDone},
		{"database proxy", dbProxyDone},
		{"sql server proxy", mssqlProxyDone},
		{"mysql proxy", mysqlProxyDone},
		{"web session listener", webProxyDone},
		{"agent broker", agentBrokerDone},
	})
}

// agentBrokerConfig is the agent broker's configuration when this process is
// to run it (PAMv2's Phase 5): its policy file turns it on, PAM_POLICY_FILE,
// as it did in pam-broker until Phase 7, and the rest of its settings are
// read from the same environment, where a name both programs read means the
// same thing (the database, the vault, the bootstrap key, TLS, the deny list).
// nil when it is not to run. It is the one broker: this server's own gave way
// to it in PAMv2's Phase 5, and its settings refuse the start (config's
// retiredBrokerSettings).
func agentBrokerConfig(cfg *config.Config) (*agentconfig.Config, error) {
	if os.Getenv("PAM_POLICY_FILE") == "" {
		return nil, nil
	}
	agentCfg, err := agentconfig.Load()
	if err != nil {
		return nil, fmt.Errorf("the agent broker's configuration: %w", err)
	}
	takeShared(agentCfg, cfg)
	return agentCfg, nil
}

// takeShared gives the agent broker the server's values of the settings both
// programs read (config.SharedSettings, PAMv2's Phase 7): read once, by the
// server, each meaning one thing. PAM_LISTEN_ADDR is the server's listener;
// the agent broker listens on PAM_AGENT_BROKER_LISTEN_ADDR (Options.ListenAddr).
func takeShared(a *agentconfig.Config, s *config.Config) {
	a.APIKey, a.AuditHMACKey, a.CommandDenyFile, a.DatabaseURL = s.APIKey, s.AuditHMACKey, s.CommandDenyFile, s.DatabaseURL
	a.DeviceHeader, a.K8sCAFile, a.ListenAddr = s.DeviceHeader, s.K8sCAFile, s.ListenAddr
	a.LogFormat, a.LogLevel, a.MasterKey, a.RequireHTTPS = s.LogFormat, s.LogLevel, s.MasterKey, s.RequireHTTPS
	a.SSHKnownHosts, a.TLSCert, a.TLSKey = s.SSHKnownHosts, s.TLSCert, s.TLSKey
	a.TrustedProxyHops, a.UserTokenTTL = s.TrustedProxyHops, s.UserTokenTTL
	a.AlertWebhookSecret, a.APIKeyMode = s.AlertWebhookSecret, s.APIKeyMode
	a.ClientCertHeader, a.ClientCertProxies = s.ClientCertHeader, s.ClientCertProxies // PAMv2's Phase 19
}

// serveProxy runs one session listener until ctx ends, closing done when it
// returns. A listener that stops for any other reason — a bind failure, say,
// rather than a graceful shutdown — is fatal: it is logged as "<name>
// stopped" and reported on errc as "<name>: <err>", because the PAM must not
// run without a session broker it was configured to have.
func serveProxy(ctx context.Context, name string, listen func(context.Context) error, done chan<- struct{}, errc chan<- error, log *slog.Logger) {
	go func() {
		defer close(done)
		if err := listen(ctx); err != nil && ctx.Err() == nil {
			log.Error(name+" stopped", "err", err)
			select {
			case errc <- fmt.Errorf("%s: %w", name, err):
			default:
			}
		}
	}()
}

// proxyDrain names one session listener whose graceful stop must finish before
// the store is closed under it.
type proxyDrain struct {
	name string
	done <-chan struct{}
}

// serveAndShutDown runs the API/portal listener until it fails or ctx is
// cancelled, then shuts it down and drains the session proxies.
//
// Split out of run() because it is the one part of that wiring genuinely
// separable: everything above it builds forty locals feeding one 65-field
// Options literal, so extracting THAT would return the same forty under a new
// name. This takes what it needs and nothing else.
//
// The drains are a slice rather than three copy-pasted selects. They were three
// near-identical blocks — the shape that loses a listener the day a fourth is
// added, which is the same hazard the two database proxies carry and now have a
// test for.
func serveAndShutDown(ctx context.Context, stop func(), cfg *config.Config, handler http.Handler, clientCert *clientcert.Verifier,
	log *slog.Logger, errc chan error, drains []proxyDrain) error {
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	tlsEnabled := cfg.TLSCert != "" && cfg.TLSKey != ""
	// Fail closed on plaintext transport when the operator demands HTTPS: the
	// bootstrap key and revealed secrets travel over this channel, so refuse to
	// start rather than silently serve them in the clear.
	if cfg.RequireHTTPS && !tlsEnabled {
		return errors.New("PAM_REQUIRE_HTTPS is set but native TLS is not configured; set PAM_TLS_CERT and PAM_TLS_KEY (or terminate TLS at a trusted proxy and unset PAM_REQUIRE_HTTPS)")
	}
	if tlsEnabled {
		srv.TLSConfig = fips.TLS(&tls.Config{MinVersion: tls.VersionTLS12}) // the cipher profile (PAMv2's Phase 22)
		if clientCert != nil {
			// Asked for, never required: a person without one signs in as
			// before. What one presents is verified again, CRL included, at
			// every request that relies on it.
			srv.TLSConfig.ClientAuth, srv.TLSConfig.ClientCAs = tls.VerifyClientCertIfGiven, clientCert.Pool()
		}
	} else {
		log.Warn("serving the API/portal over PLAINTEXT HTTP; set PAM_TLS_CERT/KEY or PAM_REQUIRE_HTTPS, or terminate TLS at a trusted proxy")
	}
	go func() {
		if tlsEnabled {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	log.Info("pam-server listening", "version", version, "commit", commit, "build", fips.Build(), "addr", cfg.ListenAddr, "tls", tlsEnabled,
		"breakglass", cfg.BreakGlassKeyHash != "", "log_level", cfg.LogLevel)

	// drainProxies cancels the run context (so each proxy's Serve returns) and
	// waits, bounded, for every one to finish flushing session audit and
	// recordings before the deferred st.Close() runs — on either exit path.
	drainProxies := func() {
		stop() // cancel ctx so the proxies drain
		for _, d := range drains {
			select {
			case <-d.done:
			case <-time.After(10 * time.Second):
				log.Warn("proxy drain timed out", "proxy", d.name)
			}
		}
	}

	select {
	case err := <-errc:
		// A listener failed. Shut the HTTP server and drain the proxy before
		// returning, so the store isn't closed under live sessions.
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		drainProxies()
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutCtx)
		drainProxies()
		return err
	}
}

// buildAlerter assembles the configured real-time alert channels (webhook,
// syslog, email) into one Notifier, fanning out when several are set. Air-gap
// mode disables all outbound alerting.
func buildAlerter(cfg *config.Config, log *slog.Logger) alert.Notifier {
	if cfg.AirGap {
		log.Info("air-gap mode: outbound alerting disabled")
		return alert.Noop{}
	}
	var ns []alert.Notifier
	if cfg.AlertWebhook != "" {
		if !strings.HasPrefix(cfg.AlertWebhook, "https://") && !strings.HasPrefix(cfg.AlertWebhook, "http://127.0.0.1") {
			log.Warn("alert webhook is not https; break-glass alerts will transit in cleartext", "url_scheme", "http")
		}
		// One webhook for both halves' events (PAMv2's Phase 8): bounded,
		// delivered by one worker, signed when PAM_ALERT_WEBHOOK_SECRET is set.
		ns = append(ns, alert.NewWebhook(cfg.AlertWebhook, 10*time.Second, cfg.AlertWebhookSecret))
		log.Info("alert channel enabled", "kind", "webhook", "signed", cfg.AlertWebhookSecret != "")
	}
	if cfg.AlertSyslog != "" {
		network, addr := "udp", cfg.AlertSyslog
		for _, p := range []string{"udp", "tcp"} {
			if rest, ok := strings.CutPrefix(addr, p+"://"); ok {
				network, addr = p, rest
			}
		}
		ns = append(ns, alert.NewSyslog(network, addr, "PAMv1"))
		log.Info("alert channel enabled", "kind", "syslog", "addr", addr)
	}
	if cfg.AlertEmailSMTP != "" && cfg.AlertEmailFrom != "" && cfg.AlertEmailTo != "" {
		to := splitAndTrim(cfg.AlertEmailTo)
		ns = append(ns, alert.NewEmail(cfg.AlertEmailSMTP, cfg.AlertEmailFrom, to, cfg.AlertEmailUser, cfg.AlertEmailPass))
		log.Info("alert channel enabled", "kind", "email", "recipients", len(to))
	}
	switch len(ns) {
	case 0:
		return alert.Noop{}
	case 1:
		return ns[0]
	default:
		return alert.Multi(ns)
	}
}

// loadGuardFile compiles a pattern file — one regular expression per line,
// blank lines and # comments ignored — into a guard, for the four controls
// that take one: the command deny and allow lists, the SFTP path deny list and
// the database step-up list. label names the file in errors, env the variable
// that set it. A bad pattern is fatal, and so is a file with no usable pattern:
// the operator asked for the control, so silently running without it is the
// one outcome that must not happen (an empty file usually means an unmounted
// ConfigMap or a bad path).
func loadGuardFile(path, label, env string) (*cmdguard.Guard, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- an operator-supplied PAM_*_FILE path, read once at startup
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", label, path, err)
	}
	g, err := cmdguard.New(cmdguard.ParseDeny(string(data)))
	if errors.Is(err, cmdguard.ErrNoPatterns) {
		return nil, fmt.Errorf("%s %q yielded no usable patterns; %s is set, so refusing to start without the control it asks for", label, path, env)
	}
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", label, path, err)
	}
	return g, nil
}

// splitAndTrim splits a comma-separated list, dropping empty/whitespace entries.
func splitAndTrim(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// startSecretRefresh wires the opt-in Conjur secret refresher, or explains why
// it did not.
//
// Every branch that declines to start it says so. The first version logged only
// on the success path, so an operator who set PAM_CONJUR_REFRESH_MIN without
// Conjur configured — or with a typo in PAM_CONJUR_URL — got a clean startup, no
// refresh, and nothing anywhere saying why. "Watching nothing happen" is the
// outcome this whole feature is supposed to prevent.
func startSecretRefresh(ctx context.Context, cfg *config.Config, client *conjur.Client,
	filled []string, resolver *auth.Resolver, st store.Store, handler *api.Server,
	alerter alert.Notifier, log *slog.Logger) error {
	if cfg.ConjurRefreshMin <= 0 {
		return nil
	}
	if client == nil {
		log.Warn("PAM_CONJUR_REFRESH_MIN is set but Conjur is not configured; no secret will be refreshed",
			"hint", "set PAM_CONJUR_URL (or PAM_SECRETS_PROVIDER=conjur) — refresh sources from Conjur only")
		return nil
	}
	overrides, err := conjur.ParseVarOverrides(os.Getenv("PAM_CONJUR_VARS"))
	if err != nil {
		return err
	}

	// The appliers ARE the definition of what can be refreshed. A secret absent
	// from this map is never fetched, never applied and never audited — which is
	// what stops a "refreshed" event being recorded for something that reached no
	// consumer.
	appliers := map[string]conjur.SecretApplier{
		"PAM_API_KEY": func(v string) error {
			// The same rule Load enforces at startup. Without it a running server
			// would adopt a bootstrap key the next restart refuses to boot with.
			if verr := config.ValidateBootstrapAPIKey(v, cfg.DatabaseURL); verr != nil {
				return verr
			}
			return resolver.SetBootstrapAPIKey(v)
		},
		"PAM_BREAK_GLASS_KEY_HASH": resolver.SetBreakGlassHash,
	}

	refresher, err := conjur.NewRefresher(ctx, client, conjur.RefreshOptions{
		Prefix:    conjur.PolicyPrefix(),
		Overrides: overrides,
		Appliers:  appliers,
		Audit: func(actx context.Context, action, detail string) error {
			return st.AppendAudit(actx, &store.AuditEvent{
				// Self-describing like every other background writer
				// (system-scheduler, system-analytics, kek-rotation, relay); a bare
				// "system" is not in the documented actor vocabulary.
				Actor: "system-conjur", Action: action, Detail: detail,
			})
		},
		OnError: func(actx context.Context, rerr error) {
			handler.Metrics().SecretRefreshFailed()
			if alerter != nil {
				alerter.Notify(actx, alert.Event{
					Type: "config.secret_refresh_failed", Actor: "system-conjur",
					Detail: "source:conjur error:" + rerr.Error(), Time: time.Now().UTC(),
				})
			}
		},
		Log: log,
	})
	if err != nil {
		return fmt.Errorf("conjur secret refresh: %w", err)
	}
	if refresher == nil {
		log.Warn("runtime secret refresh is enabled but Conjur manages none of the refreshable secrets; nothing will be refreshed",
			"refreshable", strings.Join(sortedKeys(appliers), ","),
			"hint", "create those variables under PAM_CONJUR_POLICY_PREFIX, or map them with PAM_CONJUR_VARS")
		return nil
	}

	owned := refresher.Owned()
	// Name what will ACTUALLY be refreshed, not what could be in principle. The
	// first version printed the static list, so it promised rotations that every
	// tick then skipped.
	log.Info("runtime secret refresh enabled",
		"every_min", cfg.ConjurRefreshMin,
		"refreshes", strings.Join(owned, ","),
		"restart_required_for", strings.Join(pinnedSecrets(appliers), ","))
	for _, env := range owned {
		if !slices.Contains(filled, env) {
			log.Warn("a refreshable secret is set in the environment AND managed in Conjur; enabling refresh means Conjur wins for it",
				"var", env)
		}
	}
	go refresher.Run(ctx, time.Duration(cfg.ConjurRefreshMin)*time.Minute)
	return nil
}

// sortedKeys lists an applier map's names, sorted, for logging.
func sortedKeys(m map[string]conjur.SecretApplier) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// pinnedSecrets lists the bootstrap secrets a restart is the only way to change
// — derived from the appliers, so the two lists cannot drift apart.
func pinnedSecrets(appliers map[string]conjur.SecretApplier) []string {
	var out []string
	for _, name := range conjur.AllSecrets() {
		if appliers[name] == nil {
			out = append(out, name)
		}
	}
	return out
}

// buildTicketProvider selects the ITSM connector from PAM_TICKET_PROVIDER.
//
// The default is the generic webhook when only PAM_TICKET_VALIDATE_URL is set,
// so an existing deployment keeps working untouched. The first-class connectors
// exist because a 2xx webhook can only answer "does this ticket exist" — it
// cannot check the change's state, its approved window, or whether the ticket
// names the person connecting, and without that last one a valid change number
// is a password shared with everyone in the change queue.
func buildTicketProvider(cfg *config.Config) (ticket.Provider, error) {
	pc := ticket.ProviderConfig{
		BaseURL:       cfg.TicketURL,
		User:          cfg.TicketUser,
		Token:         cfg.TicketToken,
		AllowedStates: cfg.TicketStates,
		ActorFields:   cfg.TicketActorFields,
		RequireWindow: cfg.TicketRequireWindow,
		BindActor:     cfg.TicketBindActor,
	}
	switch cfg.TicketProvider {
	case "servicenow":
		if cfg.TicketURL == "" {
			return nil, errors.New("PAM_TICKET_PROVIDER=servicenow requires PAM_TICKET_URL (e.g. https://acme.service-now.com)")
		}
		return ticket.NewServiceNow(pc), nil
	case "jira":
		if cfg.TicketURL == "" {
			return nil, errors.New("PAM_TICKET_PROVIDER=jira requires PAM_TICKET_URL (e.g. https://acme.atlassian.net)")
		}
		return ticket.NewJira(pc), nil
	case "webhook":
		if cfg.TicketValidateURL == "" {
			return nil, errors.New("PAM_TICKET_PROVIDER=webhook requires PAM_TICKET_VALIDATE_URL")
		}
		return ticket.NewWebhook(cfg.TicketValidateURL, nil), nil
	case "":
		// Unset: the webhook if one is configured, otherwise format-only (or
		// nothing). This is the pre-Phase-84 behaviour, unchanged.
		if cfg.TicketValidateURL != "" {
			return ticket.NewWebhook(cfg.TicketValidateURL, nil), nil
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("PAM_TICKET_PROVIDER must be webhook, servicenow or jira (got %q)", cfg.TicketProvider)
	}
}

// oneStream is pam-server's one SIEM stream over the one trail (PAMv2's
// Phase 6, step 4b): set by the server's settings (PAM_AUDIT_FORWARD_*) or by
// the agent broker's (PAM_SIEM_URL or PAM_SIEM_SYSLOG, when it runs here), never
// both. It keeps the agent broker's cursor and lease, takes the server
// forwarder's cursor over when it had one, and starts at the trail's head
// otherwise. nil when neither is set.
func oneStream(ctx context.Context, cfg *config.Config, agentCfg *agentconfig.Config, st store.Store, alerter alert.Notifier, log *slog.Logger) (*auditfwd.Exporter, error) {
	server, agent := cfg.AuditForwardAddr != "", agentCfg != nil && agentCfg.SIEMOn()
	switch {
	case server && agent:
		return nil, errors.New("PAM_AUDIT_FORWARD_ADDR and PAM_SIEM_URL / PAM_SIEM_SYSLOG are both set: in pam-server the SIEM stream is one (PAMv2's Phase 6); set one of them")
	case !server && !agent:
		return nil, nil
	}
	if err := takeOverCursor(ctx, st); err != nil {
		return nil, err
	}
	c := auditfwd.Config{StartAtHead: true, Log: log.With("component", "siem"),
		Notify: func(ctx context.Context, typ, detail string) {
			alerter.Notify(ctx, alert.Event{Type: typ, Actor: "system", Detail: detail, Time: time.Now().UTC()})
		}}
	if server {
		var ca *x509.CertPool
		if cfg.AuditForwardCA != "" {
			pool, err := auditfwd.LoadCA(cfg.AuditForwardCA)
			if err != nil {
				return nil, err
			}
			ca = pool
		}
		sink, err := auditfwd.NewSyslog(auditfwd.SyslogConfig{Network: cfg.AuditForwardProto, Addr: cfg.AuditForwardAddr,
			Format: auditfwd.Format(cfg.AuditForwardFormat), CA: ca, App: "PAMv1"})
		if err != nil {
			return nil, err
		}
		c.Sink, c.Product, c.Interval = sink, ocsf.Server, time.Duration(cfg.AuditForwardIntervalSec)*time.Second
		log.Info("audit SIEM stream enabled", "addr", cfg.AuditForwardAddr, "proto", cfg.AuditForwardProto, "format", cfg.AuditForwardFormat)
	} else {
		sink, err := program.SIEMSink(agentCfg, version)
		if err != nil {
			return nil, err
		}
		c.Sink, c.Product = sink, ocsf.Product{Name: "pamvmcp " + version, Vendor: "PAMvMCP"}
		c.Batch, c.Interval, c.Timeout, c.LagAlert = agentCfg.SIEMBatch, agentCfg.SIEMInterval, agentCfg.SIEMTimeout, agentCfg.SIEMLagAlert
		log.Info("audit SIEM stream enabled, from the agent broker's settings", "sink", sink.Kind(), "target", sink.Target())
	}
	return auditfwd.New(auditfwd.ServerSource(st), c)
}

// takeOverCursor makes the cursor the server's forwarder kept the one
// stream's, when the one stream has none yet, and drops the forwarder's
// settings: from here on the stream has one cursor and one lease.
func takeOverCursor(ctx context.Context, st store.Store) error {
	old, err := st.GetSetting(ctx, auditfwd.ServerCursorKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("the server forwarder's cursor: %w", err)
	}
	if err := st.SwapSetting(ctx, auditfwd.CursorKey, "", old.Value); err != nil && !errors.Is(err, store.ErrConflict) {
		return fmt.Errorf("taking over the server forwarder's cursor: %w", err)
	}
	for _, k := range []string{auditfwd.ServerCursorKey, auditfwd.ServerLeaseKey} {
		if err := st.DeleteSetting(ctx, k); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("dropping %s: %w", k, err)
		}
	}
	return nil
}

// agentsMount is the agent broker's console and API on this listener (PAMv2's
// Phase 7), under /agents/: set once program.Run has built them; until then a
// request for them is answered 503. And its way to end an OAuth login, for the
// server's own deletes.
type agentsMount struct {
	h      atomic.Pointer[http.Handler]
	logins atomic.Pointer[func(context.Context, int64) string]
}

func (m *agentsMount) set(h http.Handler) { m.h.Store(&h) }

func (m *agentsMount) setLogins(end func(context.Context, int64) string) { m.logins.Store(&end) }

// endLogin ends an OAuth login at its authorization server; "false" while the
// agent broker is still starting.
func (m *agentsMount) endLogin(ctx context.Context, credentialID int64) string {
	if end := m.logins.Load(); end != nil {
		return (*end)(ctx, credentialID)
	}
	return "false"
}

func (m *agentsMount) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p := m.h.Load(); p != nil {
		(*p).ServeHTTP(w, r)
		return
	}
	http.Error(w, "the agent broker is starting", http.StatusServiceUnavailable)
}

// bootstrapRefusedNote is the detail of the row a refused bootstrap key writes,
// the agent broker's words (internal/agents/api/resolver.go), so one refusal
// reads one way in the one trail.
const bootstrapRefusedNote = "reason:an administrator exists and PAM_API_KEY is bootstrap only (PAM_API_KEY_MODE=always keeps it)"

// serverBootstrapGate is the bootstrap-only rule over the server's people
// (PAMv2's Phase 14): an administrator exists when a person's row has the
// admin role, as the agent broker's gate reads it, and on PostgreSQL both read
// the one table of people (Phase 4). A refusal is auth.bootstrap_refused.
func serverBootstrapGate(st store.Store) auth.BootstrapGate {
	return auth.BootstrapGate{
		AdminExists: func(ctx context.Context) (bool, error) {
			var after int64
			for {
				users, err := st.ListUsers(ctx, 500, after)
				if err != nil {
					return true, err
				}
				for _, u := range users {
					if u.Role == string(auth.RoleAdmin) {
						return true, nil
					}
				}
				if len(users) < 500 {
					return false, nil
				}
				after = users[len(users)-1].ID
			}
		},
		Refused: func(ctx context.Context) {
			_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "bootstrap", Action: "auth.bootstrap_refused", Detail: bootstrapRefusedNote})
		},
	}
}

// runOpenEscrow opens an escrow export with the recipient's private key and
// writes its secrets, and what it left out, as JSON (PAMv2's Phase 20). It
// reads no environment, no database and no KEK: an export outlives them.
func runOpenEscrow(file, keyFile string, out io.Writer) error {
	if keyFile == "" {
		return errors.New("-open-escrow needs -key, the recipient's private key")
	}
	raw, err := os.ReadFile(file) // #nosec G304 -- the operator names the export to open
	if err != nil {
		return err
	}
	pemKey, err := os.ReadFile(keyFile) // #nosec G304 -- the operator names their own key
	if err != nil {
		return err
	}
	priv, err := escrow.ParsePrivateKey(pemKey)
	if err != nil {
		return err
	}
	p, hdr, err := escrow.Open(raw, priv)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"header": hdr, "secrets": p.Secrets, "left_out": p.LeftOut})
}

// upstreamTLSFrom is a pinned CA bundle's verification, or the system roots
// when verify is set, or nil (trust any, warned of by the listener).
func upstreamTLSFrom(caFile string, verify bool) (*tls.Config, error) {
	if caFile != "" {
		pem, err := os.ReadFile(caFile) // #nosec G304 -- the operator's CA bundle
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", caFile)
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
	}
	if verify {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	return nil, nil
}

// databaseUpstreamTLS is the verification of a database target's certificate
// on the credential-bearing leg: a pinned CA bundle, or the system roots.
// nil, unset, leaves the trust-any-with-warning behaviour. One value, for the
// gateways and for the MySQL rotation (PAMv2's Phase 29).
func databaseUpstreamTLS(cfg *config.Config) (*tls.Config, error) {
	if cfg.DBUpstreamCA != "" {
		pem, err := os.ReadFile(cfg.DBUpstreamCA)
		if err != nil {
			return nil, fmt.Errorf("db upstream ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("db upstream ca: no certificates found in %s", cfg.DBUpstreamCA)
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
	}
	if cfg.DBUpstreamTLSVerify {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	return nil, nil
}
