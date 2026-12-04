package sshexec

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSH certificates (Phase 34): the host trusts a certificate authority whose
// private key only the vault holds, and every call presents a user certificate
// signed for it alone — one principal, a validity of minutes, a key pair that
// exists for the length of the call. There is no password on the host to
// rotate or leak, and a certificate copied out of a session is dead before it
// could be replayed.

// DefaultCertTTL is a certificate's validity when Config.CertTTL is unset.
const DefaultCertTTL = 2 * time.Minute

// certSkew backdates ValidAfter so a host whose clock runs a little behind
// still accepts a certificate signed this second.
const certSkew = 30 * time.Second

// minCARSABits is the smallest RSA authority accepted.
const minCARSABits = 2048

// ErrCAKey is returned for key material that cannot serve as an authority.
var ErrCAKey = errors.New("not a usable ssh certificate authority key")

// CertInfo describes the certificate one call presented. None of it is secret:
// the host logs the key id and serial beside the login, which is how a line in
// the host's auth log is traced back to the call that made it.
type CertInfo struct {
	Serial      uint64
	KeyID       string
	Principal   string
	ValidAfter  time.Time
	ValidBefore time.Time
	// CAPublicKey is the authority's authorized_keys line; CAFingerprint its
	// SHA256 fingerprint as ssh-keygen prints it.
	CAPublicKey   string
	CAFingerprint string
}

// UserCert is a signed per-call certificate with its ephemeral private key.
// Wipe zeroes the private half; it is never written anywhere.
type UserCert struct {
	Info   CertInfo
	signer ssh.Signer
	priv   ed25519.PrivateKey
}

// Wipe zeroes the ephemeral private key. Safe to call more than once.
func (u *UserCert) Wipe() {
	if u != nil {
		clear(u.priv)
		u.signer = nil
	}
}

func (c Config) certTTL() time.Duration {
	if c.CertTTL <= 0 {
		return DefaultCertTTL
	}
	return c.CertTTL
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// parseCA reads an authority key and refuses what cannot serve as one: no
// PEM, a public key, a passphrase-protected key (nothing could unlock it at
// call time), DSA, and RSA under 2048 bits. The raw key is returned so the
// caller can zero an ed25519 key once it has signed.
func parseCA(pemText string) (ssh.Signer, any, error) {
	if !strings.Contains(pemText, "PRIVATE KEY") {
		return nil, nil, fmt.Errorf("%w: expected an OpenSSH or PEM private key", ErrCAKey)
	}
	raw, err := ssh.ParseRawPrivateKey([]byte(pemText))
	if err != nil {
		var pm *ssh.PassphraseMissingError
		if errors.As(err, &pm) {
			return nil, nil, fmt.Errorf("%w: the key is passphrase-protected; store it unencrypted (the vault seals it)", ErrCAKey)
		}
		return nil, nil, fmt.Errorf("%w: the key does not parse", ErrCAKey)
	}
	switch k := raw.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < minCARSABits {
			return nil, nil, fmt.Errorf("%w: RSA authorities need at least %d bits", ErrCAKey, minCARSABits)
		}
	case *ecdsa.PrivateKey, ed25519.PrivateKey, *ed25519.PrivateKey:
	default:
		return nil, nil, fmt.Errorf("%w: use an ed25519, ECDSA or RSA key", ErrCAKey)
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrCAKey, err)
	}
	return signer, raw, nil
}

// wipeRaw zeroes an ed25519 private key in place. Go offers no reliable way
// to clear an RSA or ECDSA key's big integers, so those are left to the
// garbage collector; the PEM they came from was a string and is immutable.
func wipeRaw(raw any) {
	switch k := raw.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		clear(*k)
	}
}

// CAPublicKey validates an authority key and returns its public half as an
// authorized_keys line (what a host's TrustedUserCAKeys file holds) and its
// SHA256 fingerprint. The administration API calls it when the credential is
// created, the only moment outside a call that the private key is in hand.
func CAPublicKey(pemText string) (line, fingerprint string, err error) {
	signer, raw, err := parseCA(pemText)
	if err != nil {
		return "", "", err
	}
	defer wipeRaw(raw)
	pub := signer.PublicKey()
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub), nil
}

// IssueUserCert signs a certificate for one call: a fresh ed25519 key pair,
// the principal (the only account it can log in as), keyID (what the host
// logs), a random serial, valid from now minus the skew until now plus the
// TTL, the source-address option when configured, and no extensions — no pty,
// no forwarding of any kind, no user rc — because a brokered exec needs none.
// The authority key is parsed, used once and dropped; the caller wipes the
// returned certificate's key with Wipe when the call is over.
func (c Config) IssueUserCert(caPEM, principal, keyID string) (*UserCert, error) {
	if principal == "" {
		return nil, errors.New("certificate principal is required")
	}
	ca, raw, err := parseCA(caPEM)
	if err != nil {
		return nil, err
	}
	defer wipeRaw(raw)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ephemeral key: %w", err)
	}
	keySigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		clear(priv)
		return nil, fmt.Errorf("ephemeral key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		clear(priv)
		return nil, fmt.Errorf("ephemeral key: %w", err)
	}
	var sb [8]byte
	if _, err := rand.Read(sb[:]); err != nil {
		clear(priv)
		return nil, fmt.Errorf("serial: %w", err)
	}
	now := c.now()
	after, before := now.Add(-certSkew), now.Add(c.certTTL())
	cert := &ssh.Certificate{
		Key:             sshPub,
		Serial:          binary.BigEndian.Uint64(sb[:]),
		CertType:        ssh.UserCert,
		KeyId:           keyID,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(after.Unix()),  // #nosec G115 -- a current Unix time is positive
		ValidBefore:     uint64(before.Unix()), // #nosec G115 -- a current Unix time is positive
		Permissions:     ssh.Permissions{CriticalOptions: map[string]string{}, Extensions: map[string]string{}},
	}
	if c.CertSourceAddress != "" {
		cert.CriticalOptions["source-address"] = c.CertSourceAddress
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		clear(priv)
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	certSigner, err := ssh.NewCertSigner(cert, keySigner)
	if err != nil {
		clear(priv)
		return nil, fmt.Errorf("certificate signer: %w", err)
	}
	caPub := ca.PublicKey()
	return &UserCert{
		Info: CertInfo{
			Serial: cert.Serial, KeyID: keyID, Principal: principal,
			ValidAfter: time.Unix(after.Unix(), 0).UTC(), ValidBefore: time.Unix(before.Unix(), 0).UTC(),
			CAPublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caPub))),
			CAFingerprint: ssh.FingerprintSHA256(caPub),
		},
		signer: certSigner,
		priv:   priv,
	}, nil
}

// ExecCert runs command on host:port as the certificate's principal,
// authenticating with the certificate alone. The certificate is not wiped
// here: the caller owns it and wipes it once.
func (c Config) ExecCert(ctx context.Context, host string, port int, uc *UserCert, command string) (Result, error) {
	if uc == nil || uc.signer == nil {
		return Result{}, errors.New("no certificate")
	}
	return c.run(ctx, host, port, uc.Info.Principal, ssh.PublicKeys(uc.signer), command)
}
