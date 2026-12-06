package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/config"
	"github.com/morandeirachema/pamv2/agentbroker/internal/siem"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// siemExporter builds the trail's export to a SIEM (Phase 39) or says why it
// cannot: an unreadable CA bundle or token file. Fail loud, at start; once
// running, a SIEM that is down only stops the cursor.
func siemExporter(cfg *config.Config, st store.Store, alerts alert.Notifier) (*siem.Exporter, error) {
	var pool *x509.CertPool
	if cfg.SIEMCA != "" {
		pem, err := os.ReadFile(cfg.SIEMCA) // #nosec G304 -- operator-configured CA bundle
		if err != nil {
			return nil, fmt.Errorf("siem: reading PAM_SIEM_CA: %w", err)
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("siem: PAM_SIEM_CA holds no PEM certificate")
		}
	}
	var sink siem.Sink
	if cfg.SIEMURL != "" {
		u, _ := url.Parse(cfg.SIEMURL) // validated by config
		h, err := siem.NewHTTP(siem.HTTPConfig{URL: cfg.SIEMURL, TokenFile: cfg.SIEMTokenFile, Secret: cfg.SIEMSecret, CA: pool, Timeout: cfg.SIEMTimeout, AllowHTTP: u.Scheme == "http"})
		if err != nil {
			return nil, err
		}
		sink = h
	} else {
		u, _ := url.Parse(cfg.SIEMSyslog) // validated by config: tls://host:port
		s, err := siem.NewSyslog(siem.SyslogConfig{Addr: u.Host, CA: pool, Timeout: cfg.SIEMTimeout, Version: buildInfo()})
		if err != nil {
			return nil, err
		}
		sink = s
	}
	return siem.New(st, siem.Config{
		Sink:     sink,
		Product:  "pamvmcp " + buildInfo(),
		Batch:    cfg.SIEMBatch,
		Interval: cfg.SIEMInterval,
		Timeout:  cfg.SIEMTimeout,
		LagAlert: cfg.SIEMLagAlert,
		Alerts:   alerts,
	})
}
