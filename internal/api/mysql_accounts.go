package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/store"
)

// mysqlAccountLockKey is the sweep's lock: one replica sweeps at a time.
const mysqlAccountLockKey = int64(0x70616d5f6d7961) // "pam_mya"

// RunMySQLAccountSweep drops the MySQL accounts made per session or per call
// that nobody alive holds (PAMv2's Phase 34), every interval, on one replica
// at a time, until ctx is cancelled. With no account recorded it reads the
// record and connects to nothing.
func (s *Server) RunMySQLAccountSweep(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.store.WithLeaderLock(systemContext(ctx), mysqlAccountLockKey, func(c context.Context) error {
				_, err := s.SweepMySQLAccounts(c, time.Now())
				return err
			}); err != nil {
				s.log.Warn("the sweep of MySQL accounts did not run", "err", err)
			}
		}
	}
}

// SweepMySQLAccounts is one pass of the sweep: the accounts no session or
// call has beaten for a lease, dropped as the administrative login that made
// each (mysqlacct.Maker.Sweep), and how many it dropped. A live session on
// another replica beats its account's row, and is never swept.
func (s *Server) SweepMySQLAccounts(ctx context.Context, now time.Time) (int, error) {
	m := &mysqlacct.Maker{Record: s.store, Log: s.log,
		Audit: s.auditAs,
		Alert: func(ctx context.Context, actor, action, detail string) {
			s.alerter.Notify(ctx, alert.Event{Type: action, Actor: actor, Detail: detail, Time: time.Now().UTC()})
		},
	}
	return m.Sweep(ctx, now, s.openMySQLAdmin)
}

// openMySQLAdmin is the administrative login that made a recorded account:
// its credential, on its target, opened. A record whose target or credential
// is gone cannot be swept here, and says so: the account is a human's to drop.
func (s *Server) openMySQLAdmin(ctx context.Context, row store.MySQLAccount) (mysqlwire.DialConfig, error) {
	byHand := fmt.Sprintf("drop '%s'@'%s' by hand", row.Account, row.Host)
	t, err := s.store.GetTarget(ctx, row.TargetID)
	if err != nil || t.Protocol != "mysql" {
		return mysqlwire.DialConfig{}, errors.New("its target is gone: " + byHand)
	}
	c, err := s.store.GetCredential(ctx, row.CredentialID)
	if err != nil || c.TargetID != t.ID || !c.MakesAccounts() {
		return mysqlwire.DialConfig{}, errors.New("the administrative login that made it is gone: " + byHand)
	}
	// Recorded before it is opened, as every use against a host is.
	if err := s.recordUse(ctx, "system", c, t.Name, "mysql-account-sweep"); err != nil {
		return mysqlwire.DialConfig{}, errors.New("the audit trail is unavailable")
	}
	secret, err := s.vault.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c))
	if err != nil {
		return mysqlwire.DialConfig{}, errors.New("the administrative login that made it cannot be opened")
	}
	tcfg := s.dbUpstreamTLS
	if t.CA != "" {
		// A target that names its own CA (the agent broker's) is verified
		// against it, as db_query's leg is.
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(t.CA)) {
			return mysqlwire.DialConfig{}, errors.New("the target's CA holds no certificate")
		}
		tcfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return mysqlwire.DialConfig{Addr: mysqlwire.Addr(t.Host, t.Port), User: c.Username, Password: secret, TLS: tcfg, Timeout: 10 * time.Second}, nil
}
