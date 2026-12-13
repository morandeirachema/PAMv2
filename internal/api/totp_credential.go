package api

// totp_credential.go is Phase 298: a credential whose secret is a TOTP seed,
// and the one route that uses it. The seed goes into the vault and never
// comes out; what an authorized person gets is the current code.
//
// The case it is for: an account PAMv1 vaults the password of — a cloud root
// account, a vendor portal, a registrar — is protected by a second factor
// that today lives on one person's phone. Whoever holds the phone is a single
// point of failure, and whoever photographed the QR code is a standing risk
// nobody audits. Vaulted here, every code is asked for by a named person,
// behind the same grants and approvals as the password, and written down.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/mfa"
)

// totpPeriod is the step PAMv1's generator uses: RFC 6238's default, and the
// only one it implements. A seed whose issuer asked for anything else is
// refused at creation rather than answered with codes that will not verify.
const totpPeriod = 30 * time.Second

// minTOTPSeedBytes is the shortest seed accepted. RFC 4226 requires 128 bits
// and recommends 160; ten bytes (a 16-character base32 seed) is what a large
// share of real issuers hand out, so that is the floor — below it the string
// is almost certainly a typo or a truncated paste.
const minTOTPSeedBytes = 10

// totpSeed turns what an administrator pasted into the canonical seed that is
// vaulted: upper-case base32 without spaces, dashes or padding. It accepts a
// bare seed (as shown under a QR code, often grouped in fours) or a whole
// `otpauth://totp/…` URI (what the QR code contains).
//
// A URI that asks for anything but SHA-1, six digits and a 30-second period
// is REFUSED. Those are the parameters mfa.Code computes with; storing such a
// seed would produce codes that look right and are rejected by the site,
// which is discovered at the worst moment.
func totpSeed(in string) (string, error) {
	in = strings.TrimSpace(in)
	if strings.HasPrefix(strings.ToLower(in), "otpauth://") {
		u, err := url.Parse(in)
		if err != nil {
			return "", errors.New("the otpauth:// URI could not be parsed")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return "", errors.New("only otpauth://totp URIs are supported (not hotp)")
		}
		q := u.Query()
		if a := q.Get("algorithm"); a != "" && !strings.EqualFold(a, "SHA1") {
			return "", fmt.Errorf("this TOTP uses %s; only SHA1 is supported", a)
		}
		if d := q.Get("digits"); d != "" && d != "6" {
			return "", fmt.Errorf("this TOTP uses %s digits; only 6 is supported", d)
		}
		if p := q.Get("period"); p != "" && p != "30" {
			return "", fmt.Errorf("this TOTP uses a %s-second period; only 30 is supported", p)
		}
		in = q.Get("secret")
		if in == "" {
			return "", errors.New("the otpauth:// URI carries no secret")
		}
	}
	seed := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(in))
	if seed == "" {
		return "", errors.New("secret is required")
	}
	// base32 is five bits a character.
	if len(seed)*5/8 < minTOTPSeedBytes {
		return "", fmt.Errorf("a TOTP seed must be at least %d base32 characters", (minTOTPSeedBytes*8+4)/5)
	}
	if err := mfa.Refused(); err != nil {
		return "", err // the FIPS build computes no TOTP (PAMv2's Phase 22)
	}
	if _, err := mfa.Code(seed, time.Now()); err != nil {
		return "", errors.New("the TOTP seed is not valid base32")
	}
	return seed, nil
}

// totpCode returns the current one-time code of a TOTP credential.
//
// It is a credential-access path and is gated as one: the reveal_secret
// capability on the route, then the same per-target grants, approval window,
// vendor contract and per-session MFA that reveal and checkout pass
// (gateSecretDelivery), and the DoubleLock password when the credential has
// one. It is deliberately NOT subject to PAM_REVEAL_DISABLED:
// that policy exists so that no stored secret leaves as data, and none does —
// a code is not the seed and cannot be turned back into it.
//
// The response says until when the code is good, because a code read with two
// seconds left is a failed login and a second request; the caller can wait.
func (s *Server) totpCode(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	if !s.gateSecretDelivery(w, r, target, &cred.ID, cred.Username, "credential.totp", auth.ActionRetrieve) {
		return
	}
	if !cred.YieldsCodes() {
		writeError(w, http.StatusUnprocessableEntity, "this credential is not a TOTP credential")
		return
	}
	// Through DoubleLock, as reveal and checkout are (Phase 308): a code is a
	// use of the seed, and for the account this factor protects it is the
	// access itself. A DoubleLocked seed yields a code only to a caller who
	// also gives the second password; it audits its own refusal.
	seed, err := s.doubleLockReveal(r, cred, "totp")
	if err != nil {
		writeDoubleLockError(w, err)
		return
	}
	now := time.Now()
	if err := mfa.Refused(); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	code, err := mfa.Code(seed, now)
	if err != nil {
		s.log.Error("totp credential: stored seed unusable", "credential", cred.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "the stored TOTP seed is unusable")
		return
	}
	// Fail closed, before the code leaves — every use of a secret is on the
	// trail (invariant §6), and a code is a use of the seed.
	if !s.mustAudit(w, r.Context(), "credential.totp",
		fmt.Sprintf("credential:%d target:%d user:%s", cred.ID, cred.TargetID, cred.Username)) {
		return
	}
	step := int64(totpPeriod / time.Second)
	validUntil := time.Unix((now.Unix()/step+1)*step, 0).UTC()
	writeJSON(w, http.StatusOK, map[string]any{
		"id": cred.ID, "target_id": cred.TargetID, "username": cred.Username,
		"code": code, "valid_until": validUntil, "seconds_left": int(validUntil.Sub(now).Seconds()),
	})
}
