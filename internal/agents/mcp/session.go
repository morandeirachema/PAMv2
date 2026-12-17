package mcp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"sync"
	"time"
)

// Session is one Streamable HTTP session. Since Phase 14 the session id is
// SELF-AUTHENTICATING: random bytes, an expiry and an HMAC under a key every
// replica shares (derived from the chain key under custody), so a session
// minted on one replica is accepted on any other with no shared table and no
// capacity to exhaust. A session carries NO authorization — the bearer is
// verified on every request; the id only binds a run to the identity that
// opened it and stops a leaked id being driven by someone else.
type Session struct {
	ID      string
	Owner   string // the identity subject that opened it
	Version string // negotiated protocol revision
	Expires time.Time
	client  string
}

// Client returns the client software the peer declared, or "" (the provenance
// is cached per replica; another replica reports "" for the same session).
func (s *Session) Client() string { return s.client }

// OwnedBy reports whether subject opened this session.
func (s *Session) OwnedBy(subject string) bool { return s != nil && s.Owner == subject }

// Sessions mints and verifies session ids and caches declared client
// provenance per replica.
type Sessions struct {
	key []byte
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	clients map[string]string // session id -> declared client (bounded cache)
}

const maxClientCache = 4096

// MaxClientLen bounds the declared client string in runes (gap G32). It is
// cached per replica and written to every chain row of the run, so an
// unbounded value would be a memory and storage amplifier the agent controls.
const MaxClientLen = 128

// NewSessions returns a minter/verifier over key with sessions valid for ttl.
func NewSessions(key []byte, ttl time.Duration) *Sessions {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &Sessions{key: key, ttl: ttl, now: time.Now, clients: map[string]string{}}
}

// Token layout (raw-urlsafe-base64): random(16) || expiry unix seconds (8) ||
// version byte || HMAC-SHA256(key, random || expiry || version || subject)[:16].
const (
	nonceLen = 16
	expLen   = 8
	macLen   = 16
	tokenLen = nonceLen + expLen + 1 + macLen
)

// versionCodes map negotiated revisions to one byte so the id carries it.
var versionCodes = map[string]byte{"2024-11-05": 1, "2025-03-26": 2, "2025-06-18": 3, "2025-11-25": 4}

func versionOf(code byte) string {
	for v, c := range versionCodes {
		if c == code {
			return v
		}
	}
	return Latest
}

func (r *Sessions) mac(body []byte, subject string) []byte {
	m := hmac.New(sha256.New, r.key)
	m.Write(body)
	m.Write([]byte{0})
	m.Write([]byte(subject))
	return m.Sum(nil)[:macLen]
}

// Open mints a session for owner.
func (r *Sessions) Open(owner, version string) *Session {
	buf := make([]byte, tokenLen)
	if _, err := rand.Read(buf[:nonceLen]); err != nil {
		return nil
	}
	exp := r.now().Add(r.ttl).UTC()
	binary.BigEndian.PutUint64(buf[nonceLen:nonceLen+expLen], uint64(exp.Unix())) // #nosec G115 -- a future unix time is positive
	buf[nonceLen+expLen] = versionCodes[version]
	copy(buf[nonceLen+expLen+1:], r.mac(buf[:nonceLen+expLen+1], owner))
	return &Session{ID: base64.RawURLEncoding.EncodeToString(buf), Owner: owner, Version: versionOf(buf[nonceLen+expLen]), Expires: exp}
}

// Get verifies id for subject and returns the session, or nil when the id is
// malformed, forged, expired or belongs to another identity (all one answer).
func (r *Sessions) Get(id, subject string) *Session {
	// Strict: an id has one spelling. The unused low bits of the last
	// character are otherwise ignored, so other spellings decoded to the same
	// id, and anything keyed by the string (the cached client provenance a
	// DELETE forgets) could be missed by one. Found by a test that forged an
	// id by its last two characters and, about once in a few hundred runs,
	// forged the id itself.
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) != tokenLen {
		return nil
	}
	body, tag := raw[:nonceLen+expLen+1], raw[nonceLen+expLen+1:]
	if !hmac.Equal(tag, r.mac(body, subject)) {
		return nil
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(raw[nonceLen:nonceLen+expLen])), 0).UTC() // #nosec G115 -- bounded by what Open wrote
	if !r.now().Before(exp) {
		return nil
	}
	s := &Session{ID: id, Owner: subject, Version: versionOf(raw[nonceLen+expLen]), Expires: exp}
	r.mu.Lock()
	s.client = r.clients[id]
	r.mu.Unlock()
	return s
}

// SetClient caches the client a session declared (per replica, best-effort).
func (r *Sessions) SetClient(id, client string) {
	client = clipRunes(client, MaxClientLen)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.clients) >= maxClientCache {
		for k := range r.clients { // drop one arbitrary entry: it is a cache
			delete(r.clients, k)
			break
		}
	}
	r.clients[id] = client
}

func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Close forgets a session's cached provenance; the id itself simply expires.
func (r *Sessions) Close(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.clients, id)
}

// A modern request (Phase 55) has no session. Its run is named from the
// credential it was made with, under the same key every replica shares, so
// any replica names it alike and nobody outside can.

// RunPrefix starts the name of every run a modern request belongs to. A
// session id is unpadded base64url and never holds a '.', so the two eras'
// runs cannot be taken for each other.
const RunPrefix = "run."

// RunName is the run that material, a credential that keys one, stands for:
// the same material always names the same run.
func (r *Sessions) RunName(material string) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte("modern-run\x00"))
	m.Write([]byte(material))
	return RunPrefix + base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// RunKey is the key a run is kept under while it is cut at an idle time: a
// digest of the material, never the material.
func (r *Sessions) RunKey(material string) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte("modern-run-key\x00"))
	m.Write([]byte(material))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// NewRunName is a fresh run, for material whose runs are cut at an idle time.
func NewRunName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return RunPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// IsModernRun reports whether a run name is one a modern request runs under.
func IsModernRun(name string) bool {
	return len(name) > len(RunPrefix) && name[:len(RunPrefix)] == RunPrefix
}
