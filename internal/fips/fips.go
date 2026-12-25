// Package fips is what pam-server does differently in its FIPS build
// (PAMv2's Phase 22): the same source built with the Go toolchain's FIPS
// 140-3 module (GOFIPS140=v1.0.0, the Go Cryptographic Module v1.0.0) and
// run in its enforcing mode (GODEBUG=fips140=only), in which the module
// refuses every algorithm it does not approve. It names the build, narrows
// SSH to approved algorithms, and says why something is refused.
package fips

import (
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Enforced reports whether the module refuses what it does not approve.
func Enforced() bool { return fips140.Enforced() }

// Build names the build for -version and the startup line: "standard", or
// "fips140 <module version> (enforced)" / "(on)".
func Build() string {
	if !fips140.Enabled() {
		return "standard"
	}
	mode := "on"
	if fips140.Enforced() {
		mode = "enforced"
	}
	return fmt.Sprintf("fips140 %s (%s)", fips140.Version(), mode)
}

// SSH narrows an SSH configuration to what the module approves, in FIPS mode,
// in the order of the CNSA suite's profile for SSH (RFC 9212): ECDH on P-384
// first, then P-521 and P-256 (x/crypto/ssh's default ML-KEM hybrid uses
// X25519, which the module refuses); AES-256 first, in counter mode (the
// module's AES-GCM draws its own nonce, and SSH's cannot); HMAC-SHA-512
// first, encrypt-then-MAC first. Outside FIPS mode it changes nothing: the
// standard build dials with x/crypto/ssh's defaults, which lead with the
// hybrid post-quantum key exchange, carry no CBC or RC4, and end with SHA-1
// (diffie-hellman-group14-sha1, hmac-sha1), so a target with nothing newer is
// still reached. Called on every SSH client PAMv2 builds; the server it runs
// is SSHServer's.
func SSH(c *ssh.Config) {
	if !fips140.Enabled() {
		return
	}
	c.KeyExchanges = []string{ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521, ssh.KeyExchangeECDHP256}
	c.Ciphers = []string{ssh.CipherAES256CTR, ssh.CipherAES192CTR, ssh.CipherAES128CTR}
	c.MACs = []string{ssh.HMACSHA512ETM, ssh.HMACSHA256ETM, ssh.HMACSHA512, ssh.HMACSHA256}
}

// SSHServer sets the algorithms of the SSH server PAMv2 runs, the gateway, and
// gives it its host key. In the FIPS build they are SSH's. In the standard
// build they are x/crypto/ssh's defaults, in its order, without SHA-1: the
// library still ends its lists with it, and nobody has to sign in here with
// one (finding FY). An RSA host key signs with SHA-2 alone, in both builds.
func SSHServer(c *ssh.ServerConfig, hostKey ssh.Signer) error {
	SSH(&c.Config)
	if !fips140.Enabled() {
		var d ssh.Config
		d.SetDefaults()
		c.KeyExchanges = withoutSHA1(d.KeyExchanges)
		c.MACs = withoutSHA1(d.MACs)
	}
	if hostKey.PublicKey().Type() == ssh.KeyAlgoRSA {
		s, ok := hostKey.(ssh.AlgorithmSigner)
		if !ok {
			return errors.New("the RSA host key signs only with SHA-1")
		}
		sha2, err := ssh.NewSignerWithAlgorithms(s, []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512})
		if err != nil {
			return fmt.Errorf("the RSA host key: %w", err)
		}
		hostKey = sha2
	}
	c.AddHostKey(hostKey)
	return nil
}

// withoutSHA1 returns the SSH algorithms whose names do not say SHA-1. Every
// one that uses it does (RFC 4253, RFC 9142).
func withoutSHA1(algorithms []string) []string {
	return slices.DeleteFunc(slices.Clone(algorithms), func(a string) bool { return strings.Contains(a, "sha1") })
}

// tls12Suites are the TLS 1.2 suites a PAMv2 listener accepts: ECDHE key
// agreement with an AEAD cipher only (NSA, "Eliminating Obsolete TLS
// Protocol Configurations", 2021; the CNSA profile for TLS, RFC 9151, keeps
// AES-256-GCM with SHA-384, which is in the set). No RSA key transport, no
// CBC, no SHA-1 MAC. Go orders the set itself, by what the hardware does
// fastest; the set is what the profile decides. TLS 1.3's suites are all
// AEAD and are Go's. The FIPS build's TLS drops the one its module does not
// approve (ChaCha20-Poly1305) itself.
var tls12Suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// Groups is the key exchange a PAMv2 listener accepts: the hybrid
// post-quantum groups, ML-KEM-1024 with P-384 among them (CNSA 2.0's
// direction), and the classical curves; the FIPS build accepts no X25519,
// which its module refuses. Go chooses among them itself, a hybrid whenever
// the client offers one; the set is what the profile decides.
func Groups() []tls.CurveID {
	if fips140.Enabled() {
		return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.CurveP384, tls.CurveP256, tls.CurveP521}
	}
	return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.CurveP384, tls.X25519, tls.CurveP256}
}

// TLS applies the profile of a TLS listener PAMv2 serves (its API and
// console, the agents' door, the database proxies' operator leg): TLS 1.2 at
// least, tls12Suites, Groups. It returns c.
func TLS(c *tls.Config) *tls.Config {
	if c.MinVersion < tls.VersionTLS12 {
		c.MinVersion = tls.VersionTLS12
	}
	c.CipherSuites = tls12Suites
	c.CurvePreferences = Groups()
	return c
}

// ErrRefused is an algorithm the FIPS build does not use.
var ErrRefused = errors.New("refused by the FIPS build")

// Refuse is the error for something only a non-approved algorithm can do,
// in the FIPS build's enforcing mode; nil otherwise. what names it, and why
// the algorithm it needs ("RADIUS (MD5)").
func Refuse(what string) error {
	if !fips140.Enforced() {
		return nil
	}
	return fmt.Errorf("%w: %s needs an algorithm the FIPS 140-3 module does not approve", ErrRefused, what)
}

// Client is SSH for a client configuration, returned for use inline.
func Client(c *ssh.ClientConfig) *ssh.ClientConfig {
	SSH(&c.Config)
	return c
}

// MinHMACKeyBytes is the shortest HMAC key the module accepts: 112 bits.
const MinHMACKeyBytes = 14

// HMACKeyTooShort reports an operator's HMAC secret the FIPS build's module
// would refuse at its first use: set, and under 112 bits.
func HMACKeyTooShort(secret string) bool {
	return fips140.Enforced() && secret != "" && len(secret) < MinHMACKeyBytes
}
