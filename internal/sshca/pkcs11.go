//go:build pkcs11

package sshca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"

	"github.com/miekg/pkcs11"
	"golang.org/x/crypto/ssh"
)

// oidP256 is the DER of the OID of NIST P-256 (prime256v1), CKA_EC_PARAMS.
var oidP256 = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}

// PKCS11Signer is the SSH certificate authority's key in a PKCS#11 token
// (PAMv2's Phase 27): an ECDSA P-256 key made inside the token, sensitive and
// not extractable, that signs there. The process holds a session and a
// handle; nothing it has can be turned into the key.
type PKCS11Signer struct {
	ctx     *pkcs11.Ctx
	session pkcs11.SessionHandle
	priv    pkcs11.ObjectHandle
	pub     ssh.PublicKey
	ec      *ecdsa.PublicKey
	label   string
	slot    uint
	pin     string // to log in again after a reopen
	// Made is true when the key did not exist and was made at this start.
	Made bool
	mu   sync.Mutex
}

// NewPKCS11Signer opens the token and finds the key pair labelled label, or
// makes one in the token when there is none. A private key that can leave
// the token (extractable, or not sensitive) is refused: a key that was ever
// outside the token is not one that never left it.
//
// lock, when set, holds the finding and the making against every other
// replica (pam-server gives the store's leader lock): two that started
// together against one token, each finding no key, each made one, and every
// start after refused the label as ambiguous (FL, the review of 2026-12-16).
// nil finds and makes unheld.
func NewPKCS11Signer(module, pin, tokenLabel, label string, lock func(func() error) error) (*PKCS11Signer, error) {
	if module == "" || label == "" {
		return nil, errors.New("sshca: pkcs11 needs a module and a key label")
	}
	ctx := pkcs11.New(module)
	if ctx == nil {
		return nil, fmt.Errorf("sshca: cannot load PKCS#11 module %q", module)
	}
	fail := func(err error) (*PKCS11Signer, error) {
		ctx.Destroy()
		return nil, err
	}
	if err := ctx.Initialize(); err != nil && !pkcs11Is(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
		return fail(fmt.Errorf("sshca: pkcs11 initialize: %w", err))
	}
	slot, err := pkcs11Slot(ctx, tokenLabel)
	if err != nil {
		return fail(err)
	}
	s := &PKCS11Signer{ctx: ctx, slot: slot, pin: pin, label: label}
	if err := s.open(); err != nil {
		return fail(err)
	}
	findOrMake := func() error {
		priv, ok, err := s.find(pkcs11.CKO_PRIVATE_KEY)
		if err == nil && !ok {
			if err = s.generate(); err == nil {
				priv, ok, err = s.find(pkcs11.CKO_PRIVATE_KEY)
			}
		}
		if err == nil && !ok {
			err = fmt.Errorf("sshca: no private key labelled %q in the token", label)
		}
		s.priv = priv
		return err
	}
	if lock != nil {
		err = lock(findOrMake)
	} else {
		err = findOrMake()
	}
	if err == nil {
		err = s.checkStaysInside()
	}
	if err == nil {
		err = s.readPublic()
	}
	if err != nil {
		ctx.CloseSession(s.session)
		return fail(err)
	}
	return s, nil
}

// open opens a session on the token's slot and logs in.
func (s *PKCS11Signer) open() error {
	session, err := s.ctx.OpenSession(s.slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("sshca: pkcs11 open session: %w", err)
	}
	if err := s.ctx.Login(session, pkcs11.CKU_USER, s.pin); err != nil && !pkcs11Is(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
		s.ctx.CloseSession(session)
		return fmt.Errorf("sshca: pkcs11 login: %w", err)
	}
	s.session = session
	return nil
}

// reopen opens a new session after the token dropped the one held (a token
// restarted, a session that timed out), finds the key again and holds it to
// the public key read at start: the authority does not change under a
// reopen (FL, the review of 2026-12-16). Called with s.mu held.
func (s *PKCS11Signer) reopen() error {
	_ = s.ctx.CloseSession(s.session)
	if err := s.open(); err != nil {
		return err
	}
	priv, ok, err := s.find(pkcs11.CKO_PRIVATE_KEY)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("sshca: the key labelled %q is no longer in the token", s.label)
	}
	pub := s.pub
	s.priv = priv
	if err := s.readPublic(); err != nil {
		return err
	}
	if string(s.pub.Marshal()) != string(pub.Marshal()) {
		s.pub = pub
		return fmt.Errorf("sshca: the key labelled %q is not the one this process started with", s.label)
	}
	return nil
}

// sessionLost reports a PKCS#11 error that a new session may cure.
func sessionLost(err error) bool {
	for _, code := range []uint{pkcs11.CKR_SESSION_HANDLE_INVALID, pkcs11.CKR_SESSION_CLOSED, pkcs11.CKR_USER_NOT_LOGGED_IN,
		pkcs11.CKR_DEVICE_REMOVED, pkcs11.CKR_TOKEN_NOT_PRESENT, pkcs11.CKR_OBJECT_HANDLE_INVALID, pkcs11.CKR_KEY_HANDLE_INVALID} {
		if pkcs11Is(err, code) {
			return true
		}
	}
	return false
}

// PublicKey is the authority's public key, read from the token.
func (s *PKCS11Signer) PublicKey() ssh.PublicKey { return s.pub }

// Sign hashes data with SHA-256 here and signs the digest in the token
// (CKM_ECDSA), which answers r and s, and checks the signature before it is
// used.
func (s *PKCS11Signer) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	digest := sha256.Sum256(data)
	s.mu.Lock()
	sign := func() ([]byte, error) {
		if err := s.ctx.SignInit(s.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, s.priv); err != nil {
			return nil, err
		}
		return s.ctx.Sign(s.session, digest[:])
	}
	raw, err := sign()
	if err != nil && sessionLost(err) {
		// The token dropped the session: open another, once, and sign again.
		if rerr := s.reopen(); rerr != nil {
			err = rerr
		} else {
			raw, err = sign()
		}
	}
	s.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("sshca: pkcs11 sign: %w", err)
	}
	if len(raw) != 64 {
		return nil, fmt.Errorf("sshca: the token answered a %d-byte signature, want 64", len(raw))
	}
	rs := struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])}
	if !ecdsa.Verify(s.ec, digest[:], rs.R, rs.S) {
		return nil, errors.New("sshca: the token's signature does not verify under its public key")
	}
	return &ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: ssh.Marshal(rs)}, nil
}

// Close ends the session. It does not log out: a PKCS#11 login is the
// application's, shared by every session it has open on the token, the
// vault's wrapping key's among them when both use one token, and logging
// out here would log them all out. Found by the first run against SoftHSM.
func (s *PKCS11Signer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.ctx.CloseSession(s.session)
	s.ctx.Destroy()
}

func (s *PKCS11Signer) find(class uint) (pkcs11.ObjectHandle, bool, error) {
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, s.label),
	}
	if err := s.ctx.FindObjectsInit(s.session, tmpl); err != nil {
		return 0, false, fmt.Errorf("sshca: pkcs11 find: %w", err)
	}
	objs, _, err := s.ctx.FindObjects(s.session, 2)
	_ = s.ctx.FindObjectsFinal(s.session)
	if err != nil {
		return 0, false, fmt.Errorf("sshca: pkcs11 find: %w", err)
	}
	switch len(objs) {
	case 0:
		return 0, false, nil
	case 1:
		return objs[0], true, nil
	}
	return 0, false, fmt.Errorf("sshca: two keys in the token are labelled %q; which one is the authority is not guessed", s.label)
}

// generate makes the key pair inside the token: P-256, the private key
// sensitive, not extractable, and able to sign only.
func (s *PKCS11Signer) generate() error {
	pubTmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, s.label),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, oidP256),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
	}
	privTmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, s.label),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, false),
		pkcs11.NewAttribute(pkcs11.CKA_UNWRAP, false),
		pkcs11.NewAttribute(pkcs11.CKA_DERIVE, false),
	}
	_, _, err := s.ctx.GenerateKeyPair(s.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)}, pubTmpl, privTmpl)
	if err != nil {
		return fmt.Errorf("sshca: pkcs11 make the key pair: %w", err)
	}
	s.Made = true
	return nil
}

// checkStaysInside refuses a private key the token would let out.
func (s *PKCS11Signer) checkStaysInside() error {
	attrs, err := s.ctx.GetAttributeValue(s.session, s.priv, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_NEVER_EXTRACTABLE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_ALWAYS_SENSITIVE, nil),
	})
	if err != nil {
		return fmt.Errorf("sshca: pkcs11 read the key's attributes: %w", err)
	}
	flag := func(a *pkcs11.Attribute) bool { return len(a.Value) > 0 && a.Value[0] != 0 }
	// Always sensitive as well as sensitive now: a key whose value was
	// readable once, then marked sensitive, has been out (the review of
	// 2026-12-16).
	sensitive, extractable, never, always := flag(attrs[0]), flag(attrs[1]), flag(attrs[2]), flag(attrs[3])
	if !sensitive || extractable || !never || !always {
		return fmt.Errorf("sshca: the key labelled %q could leave the token or has (sensitive %v, extractable %v, never extractable %v, always sensitive %v): an authority's key must be made in the token and never leave it", s.label, sensitive, extractable, never, always)
	}
	return nil
}

// readPublic reads the public key's point from the token.
func (s *PKCS11Signer) readPublic() error {
	pubObj, ok, err := s.find(pkcs11.CKO_PUBLIC_KEY)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("sshca: no public key labelled %q in the token", s.label)
	}
	attrs, err := s.ctx.GetAttributeValue(s.session, pubObj, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return fmt.Errorf("sshca: pkcs11 read the public key: %w", err)
	}
	if string(attrs[0].Value) != string(oidP256) {
		return fmt.Errorf("sshca: the key labelled %q is not on P-256", s.label)
	}
	// CKA_EC_POINT is the uncompressed point, wrapped in a DER OCTET STRING.
	var point []byte
	if rest, err := asn1.Unmarshal(attrs[1].Value, &point); err != nil || len(rest) != 0 {
		point = attrs[1].Value
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), point) //nolint:staticcheck // the point is the token's, in its uncompressed form
	if x == nil {
		return errors.New("sshca: the token's public point does not parse")
	}
	s.ec = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	s.pub, err = ssh.NewPublicKey(s.ec)
	return err
}

func pkcs11Slot(ctx *pkcs11.Ctx, tokenLabel string) (uint, error) {
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("sshca: pkcs11 slot list: %w", err)
	}
	if len(slots) == 0 {
		return 0, errors.New("sshca: pkcs11 no token present")
	}
	if tokenLabel == "" {
		return slots[0], nil
	}
	for _, sl := range slots {
		if ti, err := ctx.GetTokenInfo(sl); err == nil && strings.TrimSpace(ti.Label) == tokenLabel {
			return sl, nil
		}
	}
	return 0, fmt.Errorf("sshca: pkcs11 token %q not found", tokenLabel)
}

func pkcs11Is(err error, code uint) bool {
	var e pkcs11.Error
	return errors.As(err, &e) && uint(e) == code
}
