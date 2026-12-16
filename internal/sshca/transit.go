package sshca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// TransitSigner is the SSH certificate authority's key in HashiCorp Vault's
// Transit engine (PAMv2's Phase 27): Vault signs, and the process holds no CA
// key at all, only a Vault token that may ask for signatures.
//
// The key is pinned: its version and public key are read once, when the
// signer is made, and every signature is asked of that version and checked
// against that public key before it is used. A rotation of the key in Vault
// therefore does not change, behind the targets' back, the authority they
// trust; PAMv2 is restarted, or the key is moved, as a rotation of the
// authority is (the admin guide's procedure).
//
// Transit and not Vault's SSH engine: the SSH engine builds the certificate
// itself, from its own role, serial and extensions. PAMv2's certificates carry
// its own key id (who and where), its own serials (the revocation list names
// them) and the scope a grant gives; Transit signs the certificate PAMv2
// builds, so it is the same certificate whichever provider signs it.
type TransitSigner struct {
	addr, token, key string
	version          int
	pub              ssh.PublicKey
	ed               ed25519.PublicKey
	ec               *ecdsa.PublicKey
	hc               *http.Client
}

// NewTransitSigner reads the Transit key's newest version and its public key.
// addr must be https unless it is a loopback address. The key's type must be
// ed25519 or ecdsa-p256: those OpenSSH takes as a CA key and a FIPS build
// allows.
func NewTransitSigner(ctx context.Context, addr, token, key string) (*TransitSigner, error) {
	if addr == "" || token == "" || key == "" {
		return nil, errors.New("sshca: vault-transit needs an address, a token and a key name")
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("sshca: the Vault address %q is not a URL", addr)
	}
	if u.Scheme != "https" && !loopback(u.Hostname()) {
		return nil, errors.New("sshca: the Vault address must be https (it carries the token and what is signed)")
	}
	s := &TransitSigner{addr: strings.TrimRight(addr, "/"), token: token, key: key, hc: &http.Client{Timeout: 10 * time.Second}}
	var resp struct {
		Data struct {
			Type          string `json:"type"`
			LatestVersion int    `json:"latest_version"`
			Exportable    bool   `json:"exportable"`
			PlainBackup   bool   `json:"allow_plaintext_backup"`
			Imported      bool   `json:"imported_key"`
			Keys          map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := s.call(ctx, http.MethodGet, "/v1/transit/keys/"+url.PathEscape(key), nil, &resp); err != nil {
		return nil, err
	}
	// A key Vault would hand out (exportable, or backed up in plaintext), or
	// one that was made elsewhere and imported, is not one that never left
	// Vault: refused, as the PKCS#11 provider refuses an extractable key (the
	// review of 2026-12-16).
	switch {
	case resp.Data.Exportable:
		return nil, fmt.Errorf("sshca: the Transit key %s is exportable: an authority's key must not be able to leave Vault", key)
	case resp.Data.PlainBackup:
		return nil, fmt.Errorf("sshca: the Transit key %s allows a plaintext backup: an authority's key must not be able to leave Vault", key)
	case resp.Data.Imported:
		return nil, fmt.Errorf("sshca: the Transit key %s was imported: an authority's key must be made in Vault", key)
	}
	s.version = resp.Data.LatestVersion
	k, ok := resp.Data.Keys[strconv.Itoa(s.version)]
	if !ok || k.PublicKey == "" {
		return nil, fmt.Errorf("sshca: Vault holds no public key for version %d of %s", s.version, key)
	}
	switch resp.Data.Type {
	case "ed25519":
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("sshca: Vault's ed25519 public key does not parse")
		}
		s.ed = ed25519.PublicKey(raw)
		s.pub, err = ssh.NewPublicKey(s.ed)
		if err != nil {
			return nil, err
		}
	case "ecdsa-p256":
		block, _ := pem.Decode([]byte(k.PublicKey))
		if block == nil {
			return nil, errors.New("sshca: Vault's ecdsa public key is not PEM")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		ec, ok := parsed.(*ecdsa.PublicKey)
		if err != nil || !ok || ec.Curve != elliptic.P256() {
			return nil, errors.New("sshca: Vault's key is not an ecdsa P-256 public key")
		}
		s.ec = ec
		if s.pub, err = ssh.NewPublicKey(ec); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("sshca: the Transit key %s is of type %q; an SSH authority's key in Transit is ed25519 or ecdsa-p256", key, resp.Data.Type)
	}
	return s, nil
}

// PublicKey is the pinned public key: what the targets trust.
func (s *TransitSigner) PublicKey() ssh.PublicKey { return s.pub }

// Version is the Transit key version every signature is asked of.
func (s *TransitSigner) Version() int { return s.version }

// Sign asks Vault to sign data with the pinned version and checks the
// signature against the pinned public key before it is used.
func (s *TransitSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req := map[string]any{"input": base64.StdEncoding.EncodeToString(data), "key_version": s.version}
	if s.ec != nil {
		req["hash_algorithm"] = "sha2-256"
		req["marshaling_algorithm"] = "asn1"
	}
	var resp struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := s.call(ctx, http.MethodPost, "/v1/transit/sign/"+url.PathEscape(s.key), req, &resp); err != nil {
		return nil, err
	}
	parts := strings.SplitN(resp.Data.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || parts[1] != "v"+strconv.Itoa(s.version) {
		return nil, fmt.Errorf("sshca: Vault signed with %q, not version %d", resp.Data.Signature[:min(len(resp.Data.Signature), 12)], s.version)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("sshca: Vault's signature is not base64")
	}
	if s.ed != nil {
		if !ed25519.Verify(s.ed, data, raw) {
			return nil, errors.New("sshca: Vault's signature does not verify under the pinned key")
		}
		return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: raw}, nil
	}
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(raw, &rs); err != nil || len(rest) != 0 {
		return nil, errors.New("sshca: Vault's ecdsa signature does not parse")
	}
	digest := sha256.Sum256(data)
	if !ecdsa.Verify(s.ec, digest[:], rs.R, rs.S) {
		return nil, errors.New("sshca: Vault's signature does not verify under the pinned key")
	}
	return &ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: ssh.Marshal(rs)}, nil
}

func (s *TransitSigner) call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.addr+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return fmt.Errorf("sshca: Vault: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("sshca: Vault %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
