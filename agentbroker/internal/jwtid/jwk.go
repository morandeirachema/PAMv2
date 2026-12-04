package jwtid

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Phase 65 — what a proof of possession needs of this package: a public key
// read from a JWK a caller presents, its RFC 7638 thumbprint, and the same
// signature check a token gets. A DPoP-bound token says which key it is bound
// to in `cnf.jkt` (RFC 9449 §6.1); a token bound to anything else PAMvMCP
// cannot check is not accepted as a bearer.

// ThumbprintLen is the length of an RFC 7638 SHA-256 thumbprint, base64url.
const ThumbprintLen = 43

// PublicJWK reads one public key from a JWK: RSA of at least 2048 bits, EC
// P-256 or Ed25519, the kinds this package verifies with. A JWK that carries
// private members is refused: a client that sends its private key has
// stopped proving anything with it.
func PublicJWK(raw []byte) (crypto.PublicKey, error) {
	var private struct {
		D, P, Q, DP, DQ, QI, K json.RawMessage
	}
	var k jwk
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("%w: jwk", ErrInvalid)
	}
	if json.Unmarshal(raw, &private) != nil || private.D != nil || private.P != nil || private.Q != nil || private.DP != nil || private.DQ != nil || private.QI != nil || private.K != nil {
		return nil, fmt.Errorf("%w: the jwk carries private key material", ErrInvalid)
	}
	pub, err := publicKey(k)
	if err != nil {
		return nil, fmt.Errorf("%w: jwk: %v", ErrInvalid, err)
	}
	if pub == nil {
		return nil, fmt.Errorf("%w: the jwk is not an RSA, P-256 or Ed25519 key", ErrInvalid)
	}
	return pub, nil
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint of a JWK, base64url without
// padding: the hash of its required members alone, in their fixed order, so
// two spellings of one key have one thumbprint.
func Thumbprint(raw []byte) (string, error) {
	var k jwk
	if err := json.Unmarshal(raw, &k); err != nil {
		return "", fmt.Errorf("%w: jwk", ErrInvalid)
	}
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	var canon string
	switch {
	case k.Kty == "EC" && k.Crv != "" && k.X != "" && k.Y != "":
		canon = `{"crv":` + q(k.Crv) + `,"kty":"EC","x":` + q(k.X) + `,"y":` + q(k.Y) + `}`
	case k.Kty == "RSA" && k.E != "" && k.N != "":
		canon = `{"e":` + q(k.E) + `,"kty":"RSA","n":` + q(k.N) + `}`
	case k.Kty == "OKP" && k.Crv != "" && k.X != "":
		canon = `{"crv":` + q(k.Crv) + `,"kty":"OKP","x":` + q(k.X) + `}`
	default:
		return "", fmt.Errorf("%w: the jwk lacks the members its thumbprint is made of", ErrInvalid)
	}
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ValidThumbprint reports whether s is shaped as a thumbprint: 43 characters
// of the base64url alphabet, which decode to 32 bytes.
func ValidThumbprint(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(s) == ThumbprintLen && len(b) == sha256.Size
}

// CheckSignature verifies a JWS signature the way a token's is verified:
// RS256, ES256 or EdDSA, with a key of the matching kind.
func CheckSignature(alg string, key crypto.PublicKey, input, sig []byte) error {
	return verifySignature(alg, key, input, sig)
}

// confirmation reads a token's `cnf` claim (RFC 7800): "" when the token
// carries none, the thumbprint when it is bound to a key by `jkt`, and an
// error when it is bound by anything else, or by a `jkt` that is not one.
func confirmation(raw json.RawMessage) (string, error) {
	if !present(raw) {
		return "", nil
	}
	var cnf struct {
		JKT *string `json:"jkt"`
	}
	if err := json.Unmarshal(raw, &cnf); err != nil || cnf.JKT == nil {
		return "", errors.New("the token is bound to a key (cnf) by something other than jkt, which cannot be checked here")
	}
	if !ValidThumbprint(*cnf.JKT) {
		return "", errors.New("the token's cnf.jkt is not a key thumbprint")
	}
	return *cnf.JKT, nil
}
