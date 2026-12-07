// pam-broker runs the agent broker, the code that was PAMvMCP: the MCP front
// door AI agents speak to, the administration REST API and the console.
//
// Utility flags, each doing one job and exiting:
//
//	-genkey       print a fresh vault master key (PAM_MASTER_KEY)
//	-healthcheck  probe the local /healthz and exit 0 if healthy (container HEALTHCHECK)
//	-version      print the build version and commit
//	-checkpolicy  validate a policy file with the server's loader
//	-rewrap       re-seal every vault token under PAM_MASTER_KEY, opening them with PAM_MASTER_KEY_OLD
//	-verify-export FILE  check an evidence pack offline (-trust, -head, -previous, -allow-unanchored)
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/agents/program"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/config"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// Build metadata, set at link time:
//
//	go build -ldflags="-X main.version=v0.1.0 -X main.commit=$(git rev-parse --short HEAD)"
var (
	version = "dev"
	commit  = "none"
)

func buildInfo() string { return version + " (" + commit + ")" }

func main() {
	genkey := flag.Bool("genkey", false, "print a new vault master key and exit")
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit 0 if healthy")
	showVersion := flag.Bool("version", false, "print the build version and commit, then exit")
	checkpolicy := flag.String("checkpolicy", "", "validate a policy file with the server's loader and exit (0 = ok)")
	mergePeople := flag.Bool("merge-people", false, "show who gains what when the agent broker's people join the server's (PAMv2 Phase 4); with -confirm, move them; then exit")
	sameNames := flag.String("same", "", "with -merge-people: names both programs hold that are one person, comma-separated")
	confirmDigest := flag.String("confirm", "", "with -merge-people: the digest of the plan you read; moves the people")
	doRewrap := flag.Bool("rewrap", false, "re-seal every vault token under PAM_MASTER_KEY, opening them with PAM_MASTER_KEY_OLD, and exit")
	verifyExport := flag.String("verify-export", "", "check an evidence pack (GET /api/audit/export) offline and exit (0 = verified)")
	var vx verifyExportArgs
	flag.Var(&vx.trust, "trust", "with -verify-export: a public key (hex) or kid you archived; repeatable or comma-separated")
	flag.Var(&vx.heads, "head", "with -verify-export: a head archived from GET /api/audit/head; repeatable")
	flag.StringVar(&vx.previous, "previous", "", "with -verify-export: the pack of the period before, to prove no row fell between them")
	flag.BoolVar(&vx.allowUnanchored, "allow-unanchored", false, "with -verify-export: accept a pack no trusted key or head anchors (self-consistency only)")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Println("pam-broker", buildInfo())
	case *genkey:
		key, err := vault.GenerateMasterKey()
		if err != nil {
			fatal(err)
		}
		fmt.Println(key)
	case *checkpolicy != "":
		n, err := program.CheckPolicy(*checkpolicy)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("ok: %d rules\n", n)
	case *verifyExport != "":
		ok, err := runVerifyExport(*verifyExport, vx, os.Stdout)
		if err != nil {
			fatal(err)
		}
		if !ok {
			os.Exit(1)
		}
	case *doRewrap:
		if err := program.RunRewrap(); err != nil {
			fatal(err)
		}
	case *mergePeople:
		if err := program.RunMergePeople("pam-broker", *sameNames, *confirmDigest, os.Stdout); err != nil {
			fatal(err)
		}
	case *healthcheck:
		if err := runHealthcheck(); err != nil {
			fatal(err)
		}
	default:
		if err := run(); err != nil {
			fatal(err)
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "pam-broker:", err)
	os.Exit(1)
}

// runHealthcheck probes /healthz on the configured listen address.
func runHealthcheck() error {
	addr := os.Getenv("PAM_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	scheme := "http"
	client := &http.Client{Timeout: 3 * time.Second}
	if os.Getenv("PAM_TLS_CERT") != "" {
		scheme = "https"
		// The probe talks to its own process over loopback; the certificate is
		// for the service's name, not 127.0.0.1, and liveness is what is being
		// asked. Skipping verification here never touches a request from outside.
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- loopback liveness probe of our own process (gap G14)
	}
	resp, err := client.Get(scheme + "://" + addr + "/healthz") // #nosec G704 -- loopback liveness probe of our own listener address, never a request's input
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %d", resp.StatusCode)
	}
	return nil
}

// run is the agent broker until a signal ends it (internal/agents/program,
// which pam-server runs too since PAMv2's Phase 5).
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return program.Run(ctx, cfg, program.Options{Version: buildInfo()})
}
