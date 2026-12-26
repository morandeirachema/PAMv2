package program

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/agents/store/inventory"
	"github.com/morandeirachema/pamv2/internal/agents/store/trail"
	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/clientcert"
	"github.com/morandeirachema/pamv2/internal/fips"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/authzen"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/config"
	"github.com/morandeirachema/pamv2/internal/agents/dbexec"
	"github.com/morandeirachema/pamv2/internal/agents/httpexec"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/mssqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/mysqlexec"
	"github.com/morandeirachema/pamv2/internal/agents/netguard"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
	"github.com/morandeirachema/pamv2/internal/agents/redact"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/agents/winrmexec"
	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auditfwd"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/ratelimit"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// newHTTPServer builds a listener with the time bounds a public surface needs
// (gap G39): headers within 10s, the whole request within 30s (bodies are
// capped at 1 MiB, so only a slow sender is cut), idle keep-alives dropped
// after two minutes. No WriteTimeout on purpose: a brokered call may run for
// minutes (the broker's execution ceiling) before its response is written.
// doorTLS is the agents' door's TLS: the server's certificate and HTTP/2, and
// a client certificate asked for at each handshake only while an issuer takes
// X.509-SVIDs (PAMv2's Phase 19), so a reloaded issuers file decides the next
// one. Requested, never required, and verified by the bundle in agentAuth: the
// handshake proves the key. crypto/tls uses what GetConfigForClient returns in
// place of the server's configuration, so that is a clone of it, certificate
// and protocols included, never a fresh one.
func doorTLS(certFile, keyFile string, acceptsX509 func() bool) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("agents' door TLS: %w", err)
	}
	base := fips.TLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}})
	door := base.Clone()
	door.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := base.Clone()
		if acceptsX509() {
			c.ClientAuth = tls.RequestClientCert
		}
		return c, nil
	}
	return door, nil
}

// certFileFor is the file ListenAndServeTLS loads for s: none when s's
// TLSConfig already carries its certificate.
func certFileFor(s *http.Server, file string) string {
	if s.TLSConfig != nil && len(s.TLSConfig.Certificates) > 0 {
		return ""
	}
	return file
}

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
}

// sslModeOf reads sslmode from a postgres URL ("prefer" when absent, pgx's default).
func sslModeOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "unknown"
	}
	if m := u.Query().Get("sslmode"); m != "" {
		return m
	}
	return "prefer"
}

// openStore picks the store implementation from PAM_DATABASE_URL: the
// in-memory store for demos and tests, PostgreSQL (migrated at open) otherwise.
func OpenStore(ctx context.Context, cfg *config.Config) (store.Store, error) {
	if cfg.DatabaseURL == "memory" {
		return memstore.New(), nil
	}
	octx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return pgstore.OpenIn(octx, cfg.DatabaseURL, cfg.DatabaseSchema)
}

// schemaOrDefault names the schema the store lives in, for the start-up log.
func schemaOrDefault(schema string) string {
	if schema == "" {
		return pgstore.DefaultSchema
	}
	return schema
}

// buildVault opens the KEK the configuration names (local, Vault Transit, AWS
// KMS or a PKCS#11 HSM: the server's vault and settings) and, with a
// PAM_MASTER_KEY, also reads the v1: tokens this program sealed under it before
// PAMv2's Phase 2. They stay readable until -rewrap converts them.
func BuildVault(cfg *config.Config) (*vault.Vault, error) {
	kek, err := vault.NewKEK(cfg.KEK)
	if err != nil {
		return nil, err
	}
	v := vault.NewWithKEK(kek)
	if cfg.MasterKey == "" {
		return v, nil
	}
	return v.ReadsV1(cfg.MasterKey)
}

// run builds and starts the server, blocking until SIGINT/SIGTERM. The order
// matters: config → logging → vault → store → resolver → API → listeners.
// Options are what a program that runs the agent broker says about it.
type Options struct {
	// Version is the build, for the start-up line and the API.
	Version string
	// ListenAddr, when set, is where the agent broker listens instead of
	// cfg.ListenAddr: in pam-server PAM_LISTEN_ADDR is the server's, so the
	// agent broker takes PAM_AGENT_BROKER_LISTEN_ADDR (PAMv2's Phase 5).
	ListenAddr string
	// ServerDoor, when set, is the server's own door for an agent onto its
	// inventory: pam-server gives it (PAMv2's Phase 5, step 3).
	ServerDoor api.ServerDoor
	// CertificateStill is the server's check that a request presents the
	// certificate a person signed in with, still good (PAMv2's Phase 19);
	// nil refuses such a sign-in at this program's console.
	CertificateStill func(r *http.Request, sha256 string) error
	// Inventory, when set, is the server's store, where this program's
	// targets, credentials and grants are in pam-server (PAMv2's Phase 5,
	// step 5c): on PostgreSQL they move there at the first start
	// (pgstore.MoveInventory), and the store reads them there
	// (inventory.Over). pam-server gives it with ServerDoor.
	Inventory serverstore.Store
	// Trail, when set with Inventory, is the server's one audit trail (PAMv2's
	// Phase 6, step 3b): its chain and the signer lineage it signs under. This
	// program's primary rows and its chain's are its rows from the first start
	// on (trail.Open joins them there, once), its broker chains with it, and
	// its readers read its own two tables, as they were at the join, then the
	// trail (trail.Over). pam-server gives it.
	Trail *auditchain.Signers
	// SIEM, when set, is pam-server's one SIEM stream over the one trail
	// (PAMv2's Phase 6, step 4b), which pam-server runs: this program runs no
	// exporter of its own, and GET /api/siem/status answers from this one.
	SIEM *auditfwd.Exporter
	// CommandAllow, when set, is the server's command allow-list
	// (PAM_COMMAND_ALLOW_FILE): a discrete command this program runs itself,
	// db_query's statement, must be on it as on the server's proxies (PAMv2's
	// Phase 10, finding DL); ssh_exec and winrm_exec pass the server's door,
	// which applies it.
	CommandAllow *cmdguard.Guard
	// LoginIdle is the server's idle limit on a portal login
	// (PAM_LOGIN_IDLE_MIN), held at this program's human door too: a login
	// the server refuses as idle is not one here (audit of 2026-12-10).
	LoginIdle time.Duration
	// RiskEngine and RiskEvents are pam-server's one risk engine and the
	// one trail it reads (PAMv2's Phase 13): an agent is scored as a person
	// is.
	RiskEngine *analytics.Engine
	RiskEvents func(ctx context.Context, agent string, since time.Time) ([]serverstore.AuditEvent, error)
	// ServerInsights is the server's findings and privilege ranking, for the
	// administration MCP (PAMv2's Phase 13).
	ServerInsights api.ServerInsights
	// ServerGroups is the server's one way to change a person's groups.
	ServerGroups func(ctx context.Context, actor string, id int64, change func(current []string) []string) (before, after []string, err error)
	// Mount, when set, takes this program's console and administration API
	// (PAMv2's Phase 7): pam-server serves them under /agents/ on its own
	// listener, and this program's listener serves the agents' door, /mcp,
	// alone.
	Mount func(http.Handler)
	// DeletedKeepDays is how long what this program's administrators delete
	// is kept (the server's PAM_DELETED_KEEP_DAYS, PAMv2's Phase 37).
	DeletedKeepDays int
	// Logins, when set, takes this program's way to end an OAuth login at its
	// authorization server (api.Server.EndLogin), for the deletes pam-server
	// makes itself in the one inventory.
	Logins func(end func(ctx context.Context, credentialID int64) string)
	// Log, when set, is the logger to write to, and the process-wide default
	// is left alone: in pam-server it is the server's. Unset, Run sets the
	// logging up from cfg, as pam-broker did until PAMv2's Phase 7.
	Log *slog.Logger
}

// Run is the agent broker, from a loaded configuration until ctx ends:
// the vault, the store, the chain's keys, policy, the broker, the API and the
// agents' door. pam-server runs it in its own process when PAM_POLICY_FILE is
// set (PAMv2's Phase 5), and since Phase 7 nothing else does: Run refuses to
// start without the server's door, inventory, trail and listener.
func Run(ctx context.Context, cfg *config.Config, o Options) error {
	// One binary (PAMv2's Phase 7): the agent broker runs in pam-server,
	// which gives it the server's door, inventory, trail and listener.
	if o.ServerDoor == nil || o.Inventory == nil || o.Trail == nil || o.Mount == nil {
		return errors.New("the agent broker runs in pam-server since PAMv2's Phase 7: set its policy file, PAM_POLICY_FILE, in the server's environment")
	}
	log := o.Log
	if log == nil {
		log = logging.Setup(cfg.LogLevel, cfg.LogFormat).With("service", "server")
	}
	log.Info("starting", "version", o.Version)
	if o.ListenAddr != "" {
		cfg.ListenAddr = o.ListenAddr
	}

	v, err := BuildVault(cfg)
	if err != nil {
		return err
	}
	log.Info("vault ready", "kek", v.KEKID())

	st, err := OpenStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	if st, err = oneInventory(ctx, st, v, o, log); err != nil {
		return err
	}
	joined, err := oneTrail(ctx, st, o, log)
	if err != nil {
		return err
	}
	st = joined
	if cfg.DatabaseURL == "memory" {
		log.Warn("in-memory store: nothing survives a restart (demo/test only)")
	} else {
		log.Info("postgres store ready (migrations applied)", "schema", schemaOrDefault(cfg.DatabaseSchema))
		// The control-plane leg carries vault envelopes, token hashes and the
		// chain; pgx's default sslmode is prefer, which falls back to plaintext
		// without a word. Say it when it is not verified.
		if mode := sslModeOf(cfg.DatabaseURL); mode != "verify-full" && mode != "verify-ca" {
			log.Warn("PAM_DATABASE_URL does not verify the database server's certificate; set sslmode=verify-full in production", "sslmode", mode)
		}
	}

	// Custody check (Phase 29): every vault token the store holds must open
	// under this KEK now, not at the moment an agent needs it.
	if err := startupVaultCheck(ctx, st, v); err != nil {
		return err
	}

	resolver := api.NewResolver(cfg.APIKey, st)
	// People are the server's (PAMv2's Phase 4): on PostgreSQL a key resolves
	// through the server's store, its people, sign-in sessions and custom
	// profiles, so a lock, a deactivation, an expiry or an allowlist placed on
	// a person holds here as in the server. In memory they are this program's.
	if cfg.DatabaseURL != "memory" {
		octx, cancel := context.WithTimeout(ctx, 30*time.Second)
		people, err := serverpg.Open(octx, cfg.DatabaseURL)
		cancel()
		if err != nil {
			return fmt.Errorf("the server's people: %w", err)
		}
		defer people.Close()
		resolver.Over(people, people)
	}
	resolver.WithLoginIdle(o.LoginIdle)
	if cfg.APIKeyMode == config.APIKeyModeBootstrap {
		// The bootstrap key mints the first administrator and then stops
		// working (Phase 29); PAM_API_KEY_MODE=always keeps the old behaviour.
		resolver.BootstrapOnly(api.BootstrapGate(st))
		log.Info("bootstrap key is bootstrap only: refused once an administrator exists (PAM_API_KEY_MODE=always keeps it)")
	} else {
		log.Warn("PAM_API_KEY_MODE=always: the bootstrap key is a permanent administrator")
	}
	certProxies, err := clientcert.ParseProxies(cfg.ClientCertProxies)
	if err != nil {
		return err
	}
	opts := api.Options{Version: o.Version, ServerDoor: o.ServerDoor, CertificateStill: o.CertificateStill, AllowGuard: o.CommandAllow, RiskEngine: o.RiskEngine, RiskEvents: o.RiskEvents, ServerInsights: o.ServerInsights, ServerGroups: o.ServerGroups, SplitMCP: true, TrustedProxyHops: cfg.TrustedProxyHops, DeviceHeader: cfg.DeviceHeader, ClientCertHeader: cfg.ClientCertHeader, ClientCertProxies: certProxies, UserTokenTTL: cfg.UserTokenTTL}
	if cfg.AuthRatePerMin > 0 {
		opts.AuthFailures = ratelimit.New(cfg.AuthRatePerMin)
	} else {
		log.Warn("PAM_AUTH_RATE_PER_MIN=0: failed authentications are not throttled")
	}
	// The result-redaction set the broker reads on every call (Phase 21); a
	// reloaded file swaps it atomically.
	var redactSet atomic.Pointer[redact.Set]
	var issuerSet atomic.Pointer[jwtid.Verifier]
	if cfg.MCPEnabled() {
		// The agent front door: policy (fail-loud), the chain under custody, the
		// broker and the agent verifier.
		engine, err := policy.LoadFile(cfg.PolicyFile)
		if err != nil {
			return err
		}
		log.Info("policy loaded", "file", cfg.PolicyFile, "rules", len(engine.Rules()))
		hmacKey, signKey, err := loadChainKeys(ctx, st, v, cfg.AuditHMACKey)
		if err != nil {
			return err
		}
		// MCP session ids are signed under a key derived from the chain key, so
		// every replica mints and verifies the same ids (Phase 14).
		sk := hmac.New(sha256.New, hmacKey)
		sk.Write([]byte("pamvmcp-mcp-session"))
		opts.SessionKey = sk.Sum(nil)
		// Decision links (Phase 38) are signed under their own label of the
		// same custody key, so every replica verifies a link any replica minted.
		lk := hmac.New(sha256.New, hmacKey)
		lk.Write([]byte("pamvmcp-approval-link"))
		opts.ApprovalLinkKey = lk.Sum(nil)
		// The state of an OAuth login toward an upstream (Phase 48), and the
		// PKCE verifier derived from it, under a third label of the same key:
		// the replica that receives the callback verifies what any minted.
		ol := hmac.New(sha256.New, hmacKey)
		ol.Write([]byte("pamvmcp-oauth-login"))
		opts.OAuthStateKey = ol.Sum(nil)
		// The administration listener's public address: decision links are
		// built on it, and it is where an authorization server sends a
		// browser back to. Unset, a login cannot be started.
		opts.PublicURL = cfg.PublicURL
		// The one trail (PAMv2's Phase 6): the broker chains with the server's
		// chain and signs under its lineage, and the chain this program kept
		// until the join stays verifiable under the same key.
		chain := o.Trail.Chain()
		opts.Signers = o.Trail
		beforeKey, err := beforeChainKey(ctx, st, v, hmacKey)
		if err != nil {
			return err
		}
		before, err := auditchain.New(beforeKey, signKey, joined.Own())
		if err != nil {
			return err
		}
		opts.ChainBefore = before
		log.Info("audit chain ready", "signer_kid", auditchain.KeyID(chain.PublicKey()))
		opts.Broker = broker.New(engine, broker.NewRegistry(), chain).WithArgCap(cfg.MaxArgBytes).WithResultCap(cfg.MaxResultBytes).WithApproval(st, v, cfg.ApprovalTTL)
		// Parked calls past their window are swept so a stale entry can neither
		// be decided nor hold a slot of the parked-approval budget.
		go func() {
			tick := time.NewTicker(time.Minute)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-tick.C:
					if ids := opts.Broker.SweepExpiredParked(ctx, now); len(ids) > 0 {
						log.Info("expired parked approvals swept", "count", len(ids))
					}
					// Time-bound grants (Phase 23): a grant past its expiry is
					// already absent for every tool; the sweep removes the row
					// and audits grant.expired for each.
					if n, err := api.SweepExpiredGrants(ctx, st, now); err != nil {
						log.Error("expired grant sweep failed", "err", err)
					} else if n > 0 {
						log.Info("expired grants swept", "count", n)
					}
					// Delegated bearers (Phase 31) stop authenticating at their
					// expiry; the sweep removes the row and audits each one.
					if n, err := api.SweepExpiredDelegations(ctx, st, now); err != nil {
						log.Error("expired delegation sweep failed", "err", err)
					} else if n > 0 {
						log.Info("expired delegations swept", "count", n)
					}
					// Retained results (Phase 32) past their retention; runs
					// even with recording off, so rows kept before it was
					// turned off still expire on time.
					if n, err := api.SweepCallResults(ctx, st, now); err != nil {
						log.Error("retained result sweep failed", "err", err)
					} else if n > 0 {
						log.Info("retained results expired", "count", n)
					}
					// Decision links (Phase 38) past their call's window; an
					// expired link is refused before any sweep.
					if n, err := api.SweepApprovalLinks(ctx, st, now); err != nil {
						log.Error("approval link sweep failed", "err", err)
					} else if n > 0 {
						log.Info("expired approval links swept", "count", n)
					}
					// OAuth logins nobody completed in time (Phase 48), and the
					// pending credentials they would have connected.
					if n, err := api.SweepOAuthLogins(ctx, st, now); err != nil {
						log.Error("oauth login sweep failed", "err", err)
					} else if n > 0 {
						log.Info("unfinished oauth logins expired", "count", n)
					}
					// Sign-ins nobody completed in time (Phase 52).
					if n, err := api.SweepSignIns(ctx, st, now); err != nil {
						log.Error("sign-in sweep failed", "err", err)
					} else if n > 0 {
						log.Info("unfinished sign-ins expired", "count", n)
					}
					// Plans out of any window a day after they were asked for
					// (Phase 58).
					if n, err := api.SweepPlans(ctx, st, now); err != nil {
						log.Error("plan sweep failed", "err", err)
					} else if n > 0 {
						log.Info("plans swept", "count", n)
					}
					// The jtis of Security Event Tokens past the window one is
					// accepted in (Phase 57).
					if n, err := api.SweepSpentSETs(ctx, st, now); err != nil {
						log.Error("spent SET sweep failed", "err", err)
					} else if n > 0 {
						log.Info("spent SET jtis forgotten", "count", n)
					}
					// Static keys' modern runs idle past their cut (Phase 55):
					// the next call starts a new run.
					if n, err := api.SweepModernRuns(ctx, st, now); err != nil {
						log.Error("modern run sweep failed", "err", err)
					} else if n > 0 {
						log.Info("idle modern runs ended", "count", n)
					}
					// Questions to approvers' authenticators past their
					// expiry (Phase 67).
					if _, err := api.SweepBackchannel(ctx, st, now); err != nil {
						log.Error("backchannel sweep failed", "err", err)
					}
					// Proofs of possession too old to be presented again
					// (Phase 65).
					if _, err := api.SweepProofs(ctx, st, now); err != nil {
						log.Error("proof sweep failed", "err", err)
					}
					// Budget windows and run taints nothing can read any more
					// (Phase 64).
					if n, err := api.SweepAcross(ctx, st, now); err != nil {
						log.Error("policy state sweep failed", "err", err)
					} else if n > 0 {
						log.Info("old budget windows and run taints forgotten", "count", n)
					}
				}
			}
		}()
		static := agentid.NewStaticVerifier(st)
		opts.Agents = static
		if cfg.AgentIssuersFile != "" {
			// Workload identity (Phase 26): tokens from these issuers may
			// authenticate bound agents beside static keys. A file that does
			// not load refuses to start; a later bad edit keeps the last good set.
			issuers, err := jwtid.LoadIssuers(cfg.AgentIssuersFile)
			if err != nil {
				return fmt.Errorf("agent issuers: %w", err)
			}
			jv, err := jwtid.New(issuers)
			if err != nil {
				return fmt.Errorf("agent issuers: %w", err)
			}
			if err := signinNeedsPublicURL(jv, cfg.PublicURL); err != nil {
				return fmt.Errorf("agent issuers: %w", err)
			}
			// With a resource configured (Phase 28) every token must name it
			// in `aud` beside the issuer's audience; a reloaded verifier is
			// configured the same way below.
			issuerSet.Store(jv.RequireAudience(cfg.OAuthResource))
			get := func() *jwtid.Verifier { return issuerSet.Load() }
			opts.Issuers = get
			workloads := agentid.NewJWTVerifier(get, st)
			opts.Agents = agentid.Chain(static, workloads)
			opts.AgentCerts = workloads.VerifyX509 // X.509-SVIDs (PAMv2's Phase 19)
			log.Info("agent issuers loaded", "file", cfg.AgentIssuersFile, "issuers", jv.Len())
		}
		if cfg.K8sDiscoveryOn() {
			// Kubernetes discovery (Phase 37): the API server read with this
			// pod's own service account, workloads bound to agents under the
			// cluster's token issuer, which must be one PAMvMCP already trusts.
			d, err := k8sDiscovery(cfg, issuerSet.Load())
			if err != nil {
				return err
			}
			opts.K8sDiscovery = d
			log.Info("kubernetes discovery on", "api", d.Client.String(), "issuer", d.Issuer, "namespaces", len(d.Namespaces))
		}
		if cfg.OAuthResource != "" {
			// OAuth 2.1 protected resource (Phase 28): metadata, challenges and
			// scope gating on the MCP front door.
			opts.OAuthResource = cfg.OAuthResource
			opts.OAuthAuthorizationServers = cfg.OAuthAuthorizationServers
			log.Info("oauth protected resource", "resource", cfg.OAuthResource, "authorization_servers", len(cfg.OAuthAuthorizationServers), "scopes", "pam:inventory pam:tools")
		}
		// Containment: a burst limit and a daily budget per agent, and an alert
		// webhook for the events a human should hear about now.
		opts.RatePerMin = cfg.AgentRatePerMin
		opts.BudgetPerDay = cfg.AgentBudgetPerDay
		opts.AgentKeyMaxDays = cfg.AgentKeyMaxDays
		opts.DeletedKeepDays = o.DeletedKeepDays
		// A human's own assistant may read through /admin/mcp (Phase 30).
		opts.AdminMCP = cfg.AdminMCP
		opts.AllowedOrigins = cfg.MCPAllowedOrigins // Phase 55: the Origin check
		opts.MCPURL = cfg.MCPURL                    // gap G78: what a proof of possession is held to
		if cfg.AdminMCP {
			log.Info("administration MCP on: /admin/mcp serves read-only tools to human tokens on the administration listener")
		}
		opts.Broker.WithApprovalGrace(cfg.ApprovalGrace)
		// An external decision point (Phase 68): every call policy does not
		// deny is put to it as well, and what it does not permit does not run.
		if cfg.AuthZENURL != "" {
			pdp, err := authzen.New(authzen.Config{URL: cfg.AuthZENURL, TokenFile: cfg.AuthZENTokenFile, CAFile: cfg.AuthZENCA, Timeout: cfg.AuthZENTimeout})
			if err != nil {
				return err
			}
			opts.Broker.WithDecisionPoint(pdp, cfg.AuthZENSendArgs)
			log.Info("external decision point on: every call policy does not deny is evaluated there too, and no answer refuses the call",
				"timeout", cfg.AuthZENTimeout.String(), "arguments_sent", cfg.AuthZENSendArgs)
			if cfg.AuthZENTokenFile == "" {
				log.Warn("PAM_AUTHZEN_URL set without PAM_AUTHZEN_TOKEN_FILE: the decision point cannot tell the agent broker's questions from anyone else's")
			}
		}
		if cfg.AlertWebhookURL != "" {
			format, err := alert.ParseFormat(cfg.AlertFormat)
			if err != nil {
				return err
			}
			opts.Alerts = alert.NewWebhookFormat(cfg.AlertWebhookURL, 5*time.Second, cfg.AlertWebhookSecret, format)
			if cfg.AlertWebhookSecret == "" {
				log.Warn("PAM_ALERT_WEBHOOK_SECRET not set: alert deliveries are unsigned; the receiver cannot verify they came from the agent broker")
			}
			// Approval channels (Phase 38): a card for a parked call, and with
			// links on, one signed single-use decision link per approver.
			opts.AlertCards = format != alert.FormatJSON
			opts.ApprovalLinks, opts.PublicURL = cfg.ApprovalLinks, cfg.PublicURL
			log.Info("alert webhook configured", "signed", cfg.AlertWebhookSecret != "", "format", format, "approval_links", cfg.ApprovalLinks)
			if cfg.ApprovalLinks {
				log.Warn("approval links on: whoever holds an approver's link decides as that approver, once, until the call's window closes; deliver each link to its own human", "public_url", cfg.PublicURL)
			}
		}
		log.Info("agent volume controls", "rate_per_min", cfg.AgentRatePerMin, "budget_per_day", cfg.AgentBudgetPerDay, "auth_failures_per_min", cfg.AuthRatePerMin)
		// Risk signals (Phase 24): the score is always readable; suspension over a
		// threshold is an operator's choice, off unless PAM_RISK_SUSPEND_AT is set.
		opts.RiskWindow = time.Duration(cfg.RiskWindowH) * time.Hour
		opts.RiskSuspendAt = cfg.RiskSuspendAt
		// Access reviews (Phase 25): findings are computed on read; the periods
		// decide what counts as idle and as an old credential.
		opts.ReviewIdle = time.Duration(cfg.ReviewIdleDays) * 24 * time.Hour
		opts.ReviewCredAge = time.Duration(cfg.ReviewCredDays) * 24 * time.Hour
		log.Info("access reviews", "idle_days", cfg.ReviewIdleDays, "cred_days", cfg.ReviewCredDays)
		// Session recording (Phase 32): off unless PAM_RESULT_RETENTION_DAYS is set.
		opts.ResultRetention = time.Duration(cfg.ResultRetentionDays) * 24 * time.Hour
		if cfg.ResultRetentionDays > 0 {
			log.Info("session recording on: executed results are retained vault-sealed for auditors", "retention_days", cfg.ResultRetentionDays)
		}
		if cfg.RiskSuspendAt > 0 {
			log.Info("risk suspension on", "suspend_at", cfg.RiskSuspendAt, "window_h", cfg.RiskWindowH)
		} else {
			log.Info("risk suspension off (PAM_RISK_SUSPEND_AT=0); scores are reported, never enforced", "window_h", cfg.RiskWindowH)
		}
		// Command control: a configured deny file that yields no pattern is fatal
		// rather than a silently disabled control.
		if cfg.CommandDenyFile != "" {
			guard, err := cmdguard.Load(cfg.CommandDenyFile)
			if err != nil {
				return err
			}
			opts.Guard = guard
			log.Info("command deny list loaded", "file", cfg.CommandDenyFile, "patterns", guard.Size())
		} else {
			log.Warn("no PAM_COMMAND_DENY_FILE: the command guard is off; policy alone decides what runs")
		}
		// Result guardrails: the built-in patterns always apply; a configured
		// file adds more and, like the deny list, is fatal when it yields nothing.
		if cfg.RedactFile != "" {
			set, err := redact.Load(cfg.RedactFile)
			if err != nil {
				return err
			}
			redactSet.Store(set)
			log.Info("result redaction patterns loaded", "file", cfg.RedactFile, "patterns", set.Len())
		} else {
			redactSet.Store(redact.Builtin())
			log.Info("result redaction: built-in patterns only (PAM_REDACT_FILE adds more)", "patterns", redact.Builtin().Len())
		}
		opts.Broker.WithRedactor(redactSet.Load)
		opts.Upstream = mcp.ClientConfig{Timeout: cfg.UpstreamTimeout, AllowHTTP: cfg.UpstreamAllowHTTP}
		if cfg.UpstreamCA != "" {
			pem, err := os.ReadFile(cfg.UpstreamCA) // #nosec G304 -- operator-configured CA bundle
			if err != nil {
				return fmt.Errorf("PAM_UPSTREAM_CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return errors.New("PAM_UPSTREAM_CA: no certificates found")
			}
			opts.Upstream.CA = pool
		}
		if cfg.UpstreamAllowHTTP {
			log.Warn("PAM_UPSTREAM_ALLOW_HTTP: plaintext upstream MCP servers and http targets permitted; injected credentials travel in the clear")
		}
		// What an upstream or its authorization server names is fetched
		// behind a guard (Phase 63): nothing inside this network that the
		// operator did not vouch for.
		opts.NetGuard = netguard.New(cfg.OAuthPrivateHosts)
		if len(cfg.OAuthPrivateHosts) > 0 {
			log.Info("PAM_OAUTH_PRIVATE_HOSTS: private hosts a login's servers may name", "hosts", len(cfg.OAuthPrivateHosts))
		}
		// http_call (Phase 33) reaches http targets under the gateway's TLS
		// roots and plaintext rule: one policy for every outbound leg that
		// carries an injected credential.
		opts.HTTP = httpexec.Config{Timeout: cfg.HTTPTimeout, MaxBytes: int64(cfg.HTTPMaxBytes), CA: opts.Upstream.CA, AllowHTTP: cfg.UpstreamAllowHTTP}
		// The k8s_* tools (Phase 40) trust each target's own CA, never the
		// gateway's roots, and are https only whatever PAM_UPSTREAM_ALLOW_HTTP says.
		opts.K8sTools = k8s.ToolConfig{Timeout: cfg.K8sToolTimeout, MaxBytes: int64(cfg.K8sToolMaxBytes)}
		// winrm_exec (Phase 41) trusts each target's own CA and is https only.
		opts.WinRM = winrmexec.Config{Timeout: cfg.WinRMTimeout}
		opts.JITMaxMinutes = cfg.JITMaxMin
		opts.DelegationMaxMinutes = cfg.DelegationMaxMin
	} else {
		log.Warn("MCP front door is off (PAM_MCP_ADDR=off): administration-only instance")
	}
	// The ssh and postgres connectors serve the brokered tools and, on any
	// instance, credential rotation (Phase 36): an administrator rotating a
	// password reaches the host under the same host-key pinning and the
	// database under the same sslmode the tools use.
	opts.DB = dbexec.Config{Timeout: cfg.DBTimeout, MaxRows: cfg.DBMaxRows, SSLMode: cfg.DBSSLMode}
	switch cfg.DBSSLMode {
	case "disable":
		log.Warn("PAM_DB_SSLMODE=disable: the injected database password travels to targets in the clear")
	case "require":
		log.Warn("PAM_DB_SSLMODE=require encrypts the database leg but does not verify the server; a machine-in-the-middle could collect the injected password. Prefer verify-full with a CA.")
	}
	// db_query's SQL Server leg (Phase 42) shares the postgres leg's bounds.
	opts.MSSQL = mssqlexec.Config{Timeout: cfg.DBTimeout, MaxRows: cfg.DBMaxRows, TLS: cfg.MSSQLTLS}
	// And its MySQL leg (PAMv2's Phase 29): TLS always, verified by the
	// target's CA when it has one.
	opts.MySQL = mysqlexec.Config{Timeout: cfg.DBTimeout, MaxRows: cfg.DBMaxRows,
		Verify: cfg.DBSSLMode == "verify-full" || cfg.DBSSLMode == "verify-ca"}
	// Its per-call accounts (PAMv2's Phase 34) are recorded in the server's
	// store, which pam-server sweeps.
	if o.Inventory != nil {
		opts.MySQLAccounts = o.Inventory
	}
	if !opts.MySQL.Verify {
		log.Warn("db_query's MySQL leg trusts a target's certificate unchecked unless the target names its CA; set PAM_DB_SSLMODE=verify-full to check it against the system's roots")
	}
	if cfg.MSSQLTLS == mssqlexec.TLSRequire {
		log.Warn("PAM_MSSQL_TLS=require encrypts the SQL Server leg but does not verify the server; a machine-in-the-middle could collect the injected password. Prefer verify with the target's CA.")
	}
	opts.SSH = sshexec.Config{Timeout: cfg.SSHTimeout, CertTTL: cfg.SSHCertTTL, CertSourceAddress: cfg.SSHCertSource}
	if cfg.SSHKnownHosts != "" {
		cb, err := knownhosts.New(cfg.SSHKnownHosts)
		if err != nil {
			return fmt.Errorf("PAM_SSH_KNOWN_HOSTS: %w", err)
		}
		opts.SSH.HostKeyCallback = cb
		log.Info("ssh host keys pinned", "file", cfg.SSHKnownHosts)
	} else {
		opts.SSH.HostKeyCallback = ssh.InsecureIgnoreHostKey() // #nosec G106 -- documented, logged trust-any default
		log.Warn("no PAM_SSH_KNOWN_HOSTS: target host keys are NOT verified; set it before trusting ssh_exec output")
	}
	// Credential rotation on the target (Phase 36): the ssh password command,
	// and the period past which a rotatable password is a review finding.
	opts.RotateSSHCommand = cfg.RotateSSHCommand
	opts.RotateAfter = time.Duration(cfg.RotateAfterDays) * 24 * time.Hour
	if cfg.RotateAfterDays > 0 {
		log.Info("password rotation period set", "rotate_after_days", cfg.RotateAfterDays, "ssh_command", cfg.RotateSSHCommand)
	}
	// SIEM streaming (Phase 39): pam-server's one stream over the one trail
	// (PAMv2's Phase 6), which it runs; GET /api/siem/status answers for it.
	opts.SIEM = o.SIEM
	srv, err := api.New(st, v, resolver, opts)
	if err != nil {
		return err
	}
	// Approvals on the approver's phone (Phase 67): the questions due are
	// asked or polled every other second, while an issuer in force declares
	// the channel. A question is polled no oftener than its provider allows:
	// the tick only finds what is due.
	go func() {
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				if !srv.BackchannelDeclared() {
					continue
				}
				if _, err := srv.TickBackchannel(ctx, now); err != nil {
					log.Error("backchannel tick failed", "err", err)
				}
			}
		}
	}()
	// Per-call SQL Server logins left behind (Phase 60): a drop that failed,
	// or a call that never came back, dropped again every minute.
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				if n, err := srv.SweepPendingDrops(ctx, now); err != nil {
					log.Error("pending login sweep failed", "err", err)
				} else if n > 0 {
					log.Info("left-behind logins dropped", "count", n)
				}
			}
		}
	}()
	// Agents left unused (Phase 59): recorded idle and alerted past the first
	// threshold, disabled past the second, by an hourly sweep. Started here,
	// once the alert sink is set.
	if cfg.AgentIdleNoticeDays > 0 || cfg.AgentIdleDisableDays > 0 {
		notice, disable, alerts := time.Duration(cfg.AgentIdleNoticeDays)*24*time.Hour, time.Duration(cfg.AgentIdleDisableDays)*24*time.Hour, opts.Alerts
		go func() {
			tick := time.NewTicker(time.Hour)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-tick.C:
					if res, err := api.SweepIdleAgents(ctx, st, alerts, notice, disable, now); err != nil {
						log.Error("idle agent sweep failed", "err", err)
					} else if res.Noticed+res.Disabled > 0 {
						log.Info("idle agents", "noticed", res.Noticed, "disabled", res.Disabled)
					}
				}
			}
		}()
		log.Info("idle agent lifecycle on", "notice_days", cfg.AgentIdleNoticeDays, "disable_days", cfg.AgentIdleDisableDays)
	}
	if cfg.MCPEnabled() && cfg.ConfigReload > 0 {
		// Policy and deny-list edits take effect within PAM_CONFIG_RELOAD_SEC: a
		// good file swaps in and is audited; a bad one is refused, audited and
		// alerted, and the previous file stays in force (gap G27).
		audit := func(action, detail string) {
			_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "system", Action: action, Detail: detail})
		}
		go policy.Watch(ctx, cfg.PolicyFile, cfg.ConfigReload,
			func(e *policy.Engine) {
				opts.Broker.SetEngine(e)
				log.Info("policy reloaded", "file", cfg.PolicyFile, "rules", len(e.Rules()))
				audit("policy.reloaded", fmt.Sprintf("file:%s rules:%d", cfg.PolicyFile, len(e.Rules())))
			},
			func(err error) {
				log.Error("policy file changed but does not load; previous policy stays in force", "file", cfg.PolicyFile, "err", err)
				audit("policy.reload_failed", fmt.Sprintf("file:%s reason:%s", cfg.PolicyFile, broker.Field(err.Error(), 200)))
				if opts.Alerts != nil {
					opts.Alerts.Notify(ctx, alert.Event{Type: "policy.reload_failed", Actor: "system", Detail: err.Error(), Time: time.Now().UTC()})
				}
			})
		if cfg.CommandDenyFile != "" {
			go cmdguard.Watch(ctx, cfg.CommandDenyFile, cfg.ConfigReload,
				func(g *cmdguard.Guard) {
					srv.SetGuard(g)
					log.Info("command deny list reloaded", "file", cfg.CommandDenyFile, "patterns", g.Size())
					audit("denylist.reloaded", fmt.Sprintf("file:%s patterns:%d", cfg.CommandDenyFile, g.Size()))
				},
				func(err error) {
					log.Error("deny list changed but does not load; previous list stays in force", "file", cfg.CommandDenyFile, "err", err)
					audit("denylist.reload_failed", fmt.Sprintf("file:%s reason:%s", cfg.CommandDenyFile, broker.Field(err.Error(), 200)))
				})
		}
		if cfg.RedactFile != "" {
			go redact.Watch(ctx, cfg.RedactFile, cfg.ConfigReload,
				func(s *redact.Set) {
					redactSet.Store(s)
					log.Info("result redaction patterns reloaded", "file", cfg.RedactFile, "patterns", s.Len())
					audit(store.ActionRedactReloaded, fmt.Sprintf("file:%s patterns:%d", cfg.RedactFile, s.Len()))
				},
				func(err error) {
					log.Error("redaction file changed but does not load; previous patterns stay in force", "file", cfg.RedactFile, "err", err)
					audit(store.ActionRedactReloadFailed, fmt.Sprintf("file:%s reason:%s", cfg.RedactFile, broker.Field(err.Error(), 200)))
				})
		}
		if cfg.AgentIssuersFile != "" {
			go jwtid.Watch(ctx, cfg.AgentIssuersFile, cfg.ConfigReload,
				func(v *jwtid.Verifier) {
					if err := signinNeedsPublicURL(v, cfg.PublicURL); err != nil {
						log.Error("issuers file changed but cannot be used; previous issuers stay in force", "file", cfg.AgentIssuersFile, "err", err)
						audit(store.ActionIssuersReloadFailed, fmt.Sprintf("file:%s reason:%s", cfg.AgentIssuersFile, broker.Field(err.Error(), 200)))
						return
					}
					issuerSet.Store(v.RequireAudience(cfg.OAuthResource))
					log.Info("agent issuers reloaded", "file", cfg.AgentIssuersFile, "issuers", v.Len())
					audit(store.ActionIssuersReloaded, fmt.Sprintf("file:%s issuers:%d", cfg.AgentIssuersFile, v.Len()))
				},
				func(err error) {
					log.Error("issuers file changed but does not load; previous issuers stay in force", "file", cfg.AgentIssuersFile, "err", err)
					audit(store.ActionIssuersReloadFailed, fmt.Sprintf("file:%s reason:%s", cfg.AgentIssuersFile, broker.Field(err.Error(), 200)))
				})
		}
	}

	// One console (PAMv2's Phase 7): the administration is pam-server's
	// listener's; this one is the agents' door.
	if o.Logins != nil {
		o.Logins(srv.EndLogin)
	}
	o.Mount(srv.Handler())
	httpSrv := newHTTPServer(cfg.ListenAddr, srv.MCPHandler())
	if cfg.TLSEnabled() {
		tc, err := doorTLS(cfg.TLSCert, cfg.TLSKey, func() bool {
			v := issuerSet.Load()
			return v != nil && v.AcceptsX509()
		})
		if err != nil {
			return err
		}
		httpSrv.TLSConfig = tc
	}
	errc := make(chan error, 2)
	serve := func(name string, s *http.Server) {
		log.Info(name+" listening", "addr", s.Addr, "tls", cfg.TLSEnabled())
		var err error
		if cfg.TLSEnabled() {
			// Each server's TLSConfig carries its certificate (doorTLS for
			// the agents' door), so nothing is loaded twice.
			err = s.ListenAndServeTLS(certFileFor(s, cfg.TLSCert), certFileFor(s, cfg.TLSKey))
		} else {
			err = s.ListenAndServe()
		}
		if !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}
	go serve("mcp", httpSrv)
	var mcpSrv *http.Server
	if cfg.MCPEnabled() && cfg.MCPAddr != "" {
		mcpSrv = newHTTPServer(cfg.MCPAddr, srv.MCPHandler())
		if httpSrv.TLSConfig != nil {
			mcpSrv.TLSConfig = httpSrv.TLSConfig.Clone() // the same door
		}
		go serve("mcp", mcpSrv)
	}

	select {
	case <-ctx.Done():
		log.Info("shutdown requested")
	case err := <-errc:
		return err
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if mcpSrv != nil {
		_ = mcpSrv.Shutdown(shutdownCtx)
	}
	return httpSrv.Shutdown(shutdownCtx)
}

// signinNeedsPublicURL refuses an issuer set that declares sign-in (Phase 52)
// on a server with no public address: the provider would have nowhere to send
// the browser back to, and every proof would fail at its last step.
func signinNeedsPublicURL(v *jwtid.Verifier, publicURL string) error {
	if all := v.SignInIssuers(); len(all) > 0 && publicURL == "" {
		return fmt.Errorf("issuer %s declares signin, which needs PAM_PUBLIC_URL: the identity provider sends the browser back to <PAM_PUBLIC_URL>/api/signin/callback", all[0])
	}
	return nil
}

// movable is a store whose inventory can move into the server's tables
// (pgstore).
type movable interface {
	MoveInventory(ctx context.Context, v pgstore.Sealer) error
}

// oneInventory makes the inventory one in pam-server (PAMv2's Phase 5, step
// 5c): this program's targets, credentials and grants move into the server's
// tables at the first start on PostgreSQL, and st reads them there from then
// on, in memory too. Until Phase 7 pam-broker alone kept an inventory of its
// own and refused a database whose inventory had moved.
func oneInventory(ctx context.Context, st store.Store, v *vault.Vault, o Options, log *slog.Logger) (store.Store, error) {
	m, onPostgres := st.(movable)
	if onPostgres {
		if err := m.MoveInventory(ctx, v); err != nil {
			return st, err
		}
		log.Info("inventory: the server's tables hold this program's targets, credentials and grants")
	}
	return inventory.Over(st, o.Inventory), nil
}

// oneTrail makes this program's audit trail the server's one trail in
// pam-server (PAMv2's Phase 6, step 3b): at the first start the trail's ids
// are lifted above this program's own and a joining row records where its
// own two tables end, with its chain's head signed by the trail's signer;
// from then on its rows are the trail's. Until Phase 7 pam-broker alone kept
// a trail of its own.
func oneTrail(ctx context.Context, st store.Store, o Options, log *slog.Logger) (*trail.Store, error) {
	// The joining head is signed by the signer in force, when the lineage
	// can be read; else by the one the chain holds, which the lineage names too.
	if _, err := o.Trail.Sync(ctx); err != nil {
		log.Warn("audit trail: the signer lineage is unreadable; the joining head is signed by the chain's current signer", "err", err)
	}
	j, wrote, err := trail.Open(ctx, st, o.Inventory, o.Trail.Chain())
	if err != nil {
		return nil, fmt.Errorf("the one audit trail: %w", err)
	}
	if wrote {
		log.Info("audit trail: this program's rows are the server's one trail's from here on", "joined_at", j.ID,
			"audit_before", j.AuditBefore, "chain_before", j.ChainBefore)
	}
	return trail.Over(st, o.Inventory, j), nil
}
