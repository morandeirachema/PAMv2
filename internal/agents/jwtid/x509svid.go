package jwtid

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
)

// PAMv2's Phase 19 — X.509-SVIDs at the agents' door. An issuer declared
// `spiffe: {trust_domain: …, x509: true}` takes, beside its JWT-SVIDs, an
// agent's X.509-SVID presented as the TLS client certificate: verified by the
// `x509-svid` authorities of the trust domain's bundle, held to what an
// X.509-SVID is (X509-SVID §4 and §5: one SPIFFE ID as the one URI SAN, a
// leaf that is no CA and signs nothing but itself), and named by that SPIFFE
// ID, which binds to an agent exactly as the same ID in a JWT-SVID's `sub`.

// AcceptsX509 reports whether any issuer takes X.509-SVIDs: the agents' door
// asks a client for a certificate only then.
func (v *Verifier) AcceptsX509() bool {
	if v == nil {
		return false
	}
	for _, st := range v.spiffe {
		if st.cfg.SPIFFE.X509 {
			return true
		}
	}
	return false
}

// VerifyX509SVID verifies a TLS client certificate chain (the leaf first) as
// an X.509-SVID and returns the claims it stands for: Issuer the declared
// issuer of its trust domain, Subject its SPIFFE ID, Expiry the leaf's
// NotAfter, and ID a name for it that is not the certificate. Every
// failure is ErrInvalid.
func (v *Verifier) VerifyX509SVID(ctx context.Context, chain []*x509.Certificate) (Claims, error) {
	if v == nil || len(chain) == 0 || chain[0] == nil {
		return Claims{}, fmt.Errorf("%w: no certificate", ErrInvalid)
	}
	leaf := chain[0]
	if leaf.IsCA || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return Claims{}, fmt.Errorf("%w: not an X.509-SVID leaf", ErrInvalid)
	}
	if len(leaf.URIs) != 1 || len(leaf.URIs[0].String()) > maxSPIFFEID {
		return Claims{}, fmt.Errorf("%w: an X.509-SVID names one SPIFFE ID", ErrInvalid)
	}
	id := leaf.URIs[0].String()
	td := trustDomainOf(id)
	st, ok := v.spiffe[td]
	if !ok || !st.cfg.SPIFFE.X509 || !spiffeIDIn(id, td) {
		return Claims{}, fmt.Errorf("%w: no issuer takes X.509-SVIDs of that trust domain", ErrInvalid)
	}
	auths, err := v.authoritiesFor(ctx, st)
	if err != nil {
		return Claims{}, err
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	for _, a := range auths {
		roots.AddCert(a)
	}
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	now := v.now()
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return Claims{}, fmt.Errorf("%w: the X.509-SVID does not verify by its trust domain's bundle", ErrInvalid)
	}
	sum := sha256.Sum256(leaf.Raw)
	return Claims{Issuer: st.cfg.Issuer, Subject: id, Expiry: leaf.NotAfter, IssuedAt: leaf.NotBefore,
		ID: "x509:" + hex.EncodeToString(sum[:])}, nil
}

// authoritiesFor is the trust domain's X.509 authorities, read again on the
// schedule its JWT keys are (keyFor's rules: one fetch at a time, a failed
// read keeps what was published).
func (v *Verifier) authoritiesFor(ctx context.Context, st *issuerState) ([]*x509.Certificate, error) {
	v.mu.Lock()
	held := st.authorities
	fresh := st.client == nil || v.now().Sub(st.fetchedAt) < st.keyAge()
	v.mu.Unlock()
	if fresh {
		if len(held) == 0 {
			return nil, fmt.Errorf("%w: the bundle holds no x509-svid authority", ErrInvalid)
		}
		return held, nil
	}
	st.fetchMu.Lock()
	defer st.fetchMu.Unlock()
	v.mu.Lock()
	now := v.now()
	if now.Sub(st.fetchedAt) < st.keyAge() || (!st.lastRefresh.IsZero() && now.Sub(st.lastRefresh) < retryEmpty) {
		held = st.authorities
		v.mu.Unlock()
		if len(held) == 0 {
			return nil, fmt.Errorf("%w: the bundle holds no x509-svid authority", ErrInvalid)
		}
		return held, nil
	}
	st.lastRefresh = now
	v.mu.Unlock()
	keys, auths, hint, err := fetchJWKS(ctx, st.client, st.cfg.JWKSURL, true)
	if err != nil {
		if len(held) > 0 {
			return held, nil
		}
		return nil, fmt.Errorf("%w: bundle fetch: %v", ErrInvalid, err)
	}
	v.mu.Lock()
	st.keys, st.authorities, st.fetchedAt, st.maxAge = keys, auths, v.now(), hint
	v.mu.Unlock()
	if len(auths) == 0 {
		return nil, errors.New("jwtid: the bundle holds no x509-svid authority")
	}
	return auths, nil
}
