//go:build !pkcs11

package sshca

import (
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

// PKCS11Signer is the SSH authority's key in a PKCS#11 token; this build was
// made without the pkcs11 tag, and has none (deploy/docker/Dockerfile.pkcs11
// builds one that does).
type PKCS11Signer struct{ Made bool }

// NewPKCS11Signer reports that this build has no PKCS#11.
func NewPKCS11Signer(module, pin, tokenLabel, label string, lock func(func() error) error) (*PKCS11Signer, error) {
	return nil, errors.New("sshca: PAM_SSH_CA_PROVIDER=pkcs11 needs the pkcs11 build (deploy/docker/Dockerfile.pkcs11)")
}

// PublicKey is never reached: there is no signer to call it on.
func (s *PKCS11Signer) PublicKey() ssh.PublicKey { return nil }

// Sign is never reached.
func (s *PKCS11Signer) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("sshca: no PKCS#11 in this build")
}

// Close does nothing.
func (s *PKCS11Signer) Close() {}
