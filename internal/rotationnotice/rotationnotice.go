// Package rotationnotice tells an address that a credential rotated (PAMv2's
// Phase 26). When a secret rotates PAMv2 updates the dependents it was told
// about, itself; anything else that holds a copy, a pipeline or a
// configuration system, used to learn at its next read, or at its next
// failure. A notice says which credential, when, and what started it, and
// never the secret nor any sealed form of it: the receiver comes and fetches
// what it is allowed to, by the door it already uses.
//
// What an address must pass before PAMv2 will call it is decided here, and it
// is the operator's word and nothing weaker: the host is one of
// PAM_ROTATION_NOTICE_HOSTS, the scheme is https, the certificate verifies
// (against the system's roots, or PAM_ROTATION_NOTICE_CA), and a redirect is
// not followed. An administrator who can make a subscription cannot make
// PAMv2 call anything the operator did not name, and a name the operator
// listed cannot be answered by a server that does not hold its certificate.
// With the list unset the feature is off.
package rotationnotice

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
)

// Type is the "type" of every notice.
const Type = "credential.rotated"

// Body is a notice as it is sent: JSON, signed whole.
type Body struct {
	Type         string `json:"type"`
	NoticeID     int64  `json:"notice_id"`
	CredentialID int64  `json:"credential_id"`
	TargetID     int64  `json:"target_id"`
	Target       string `json:"target"`
	Account      string `json:"account"`
	// SharedAccount names the shared account the credential attaches, when
	// it does: one rotation, and a notice for each target that holds it.
	SharedAccount string    `json:"shared_account,omitempty"`
	RotatedAt     time.Time `json:"rotated_at"`
	Cause         string    `json:"cause"`
	// Attempt counts from 1. A receiver that answered an earlier attempt and
	// was not heard sees the same notice_id again.
	Attempt int `json:"attempt"`
}

// GiveUpAfter is how long after a rotation its notice is still tried. A
// receiver that is down for a night gets its notice in the morning; one that
// is gone is given up on, on record.
const GiveUpAfter = 24 * time.Hour

// Backoff is the wait after the nth failed attempt (from 1): one minute,
// doubling, an hour at most.
func Backoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 7 {
		return time.Hour
	}
	return time.Duration(1<<(attempts-1)) * time.Minute
}

// Hosts is the operator's list of the hosts PAMv2 may send a notice to
// (PAM_ROTATION_NOTICE_HOSTS): "host", any port, or "host:port", that one.
type Hosts map[string]bool

// ParseHosts reads a comma-separated list, in any capitals.
func ParseHosts(list string) Hosts {
	h := Hosts{}
	for _, f := range strings.Split(list, ",") {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			h[f] = true
		}
	}
	return h
}

// Allows reports whether u's host is one the operator named.
func (h Hosts) Allows(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return host != "" && (h[host] || h[net.JoinHostPort(host, port)])
}

// CheckURL is what an address must pass: https, a host the operator named, no
// credentials in it and no fragment. It is asked when a subscription is made
// and again before every notice, since the list is the operator's to change.
func CheckURL(raw string, hosts Hosts) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, errors.New("the address is not a URL")
	}
	switch {
	case u.Scheme != "https":
		return nil, errors.New("the address must be https")
	case u.User != nil:
		return nil, errors.New("the address must hold no credentials: the notice is signed, not authenticated by its URL")
	case u.Fragment != "":
		return nil, errors.New("the address must hold no fragment")
	case u.RawQuery != "" || u.ForceQuery:
		// A token in the query is a bearer the address carries, and the
		// address stands in the trail (rotation.subscription_create) and in
		// the listing; a notice is authenticated by its signature, not its
		// address (FO, the review of 2026-12-16).
		return nil, errors.New("the address must hold no query string: a token there would stand in the trail; the notice is signed, and the receiver checks the signature")
	case len(raw) > 2048:
		return nil, errors.New("the address is too long")
	case !hosts.Allows(u):
		return nil, fmt.Errorf("the host %q is not one PAM_ROTATION_NOTICE_HOSTS names", u.Host)
	}
	return u, nil
}

// Sender sends notices to the hosts the operator named.
type Sender struct {
	hosts Hosts
	http  *http.Client
}

// NewSender returns a sender for hosts. roots, when set, are the authorities
// a receiver's certificate must chain to (PAM_ROTATION_NOTICE_CA); nil is the
// system's. There is no switch that turns verification off.
func NewSender(hosts Hosts, roots *x509.CertPool, timeout time.Duration) *Sender {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	return &Sender{hosts: hosts, http: &http.Client{
		Transport: tr,
		Timeout:   timeout,
		// A redirect is not followed: the address that was checked is the
		// address that is called.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Enabled reports whether the operator named any host.
func (s *Sender) Enabled() bool { return s != nil && len(s.hosts) > 0 }

// Hosts is the list this sender was given.
func (s *Sender) Hosts() Hosts { return s.hosts }

// Send posts b to rawURL, signed with secret as an alert is
// (alert.SignatureHeader: "sha256=" and the hex HMAC-SHA256 of the body). It
// is delivered when the receiver answers 2xx; anything else is an error that
// says what happened and never what the receiver wrote back.
func (s *Sender) Send(ctx context.Context, rawURL string, secret []byte, b Body) error {
	u, err := CheckURL(rawURL, s.hosts)
	if err != nil {
		return err
	}
	b.Type = Type
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(alert.SignatureHeader, alert.Sign(secret, body))
	resp, err := s.http.Do(req)
	if err != nil {
		return fmt.Errorf("not delivered: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %d", resp.StatusCode)
	}
	return nil
}
