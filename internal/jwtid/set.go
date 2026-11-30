package jwtid

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Phase 57 — OpenID Shared Signals. An issuer that declares `signals:` is a
// transmitter: it signs Security Event Tokens (RFC 8417) about its subjects
// and pushes them to PAMvMCP (RFC 8935). A SET is held to the same keys as
// the issuer's other tokens, to its own explicit type, to PAMvMCP's audience,
// to a recent issue time, and carries a jti the receiver spends once.

// SETType is the explicit type of a Security Event Token (RFC 8417 §2.3).
const SETType = "secevent+jwt"

// SETMaxAge is how old a SET may be when it arrives: a transmitter retries a
// push it could not deliver, but an old event is not acted on as a new one.
// A receiver remembers spent jtis at least this long.
const SETMaxAge = 24 * time.Hour

func isSETType(typ string) bool {
	t := strings.ToLower(strings.TrimPrefix(strings.ToLower(typ), "application/"))
	return t == SETType
}

func unixOrZero(v *int64) time.Time {
	if v == nil {
		return time.Time{}
	}
	return time.Unix(*v, 0).UTC()
}

// SET is a verified Security Event Token.
type SET struct {
	Issuer   string
	JTI      string
	IssuedAt time.Time
	// Events are the event payloads by event type URI.
	Events map[string]json.RawMessage
	// Subject is the subject the SET is about, at its issuer: the `sub` of an
	// iss_sub identifier naming this issuer, or the id of an opaque one
	// (RFC 9493), at the top level (`sub_id`) or in the event; "" when it
	// names none PAMvMCP can act on. SubjectFormat is the format read.
	Subject       string
	SubjectFormat string
	// toe is the SET's time of event, when it carries one.
	toe *int64
}

// EventTime is when the event happened: its `event_timestamp` (CAEP), else
// the SET's `toe`, else its issue time.
func (s *SET) EventTime(eventType string) time.Time {
	var e struct {
		At *int64 `json:"event_timestamp"`
	}
	if raw, ok := s.Events[eventType]; ok && json.Unmarshal(raw, &e) == nil && e.At != nil {
		return time.Unix(*e.At, 0).UTC()
	}
	if s.toe != nil {
		return time.Unix(*s.toe, 0).UTC()
	}
	return s.IssuedAt
}

// Signals reports whether the issuer is a Shared Signals transmitter, and
// the audience its SETs must name ("" = PAMvMCP's public address).
func (v *Verifier) Signals(issuer string) (audience string, ok bool) {
	if v == nil {
		return "", false
	}
	st, found := v.issuers[issuer]
	if !found || st.cfg.Signals == nil {
		return "", false
	}
	return st.cfg.Signals.Audience, true
}

// VerifySET verifies a pushed Security Event Token: the signature by its
// issuer's keys, an issuer that declares signals, the explicit type, the
// audience (the issuer's own, else defaultAudience), an issue time neither
// in the future nor older than SETMaxAge, a jti, and at least one event.
// It does not spend the jti; the receiver does.
func (v *Verifier) VerifySET(ctx context.Context, token, defaultAudience string) (*SET, error) {
	st, h, p, raw, err := v.signedTyped(ctx, token)
	if err != nil {
		return nil, err
	}
	if !isSETType(h.Typ) {
		return nil, fmt.Errorf("%w: not a security event token (typ %q)", ErrInvalid, h.Typ)
	}
	if st.cfg.Signals == nil {
		return nil, fmt.Errorf("%w: issuer %q declares no signals", ErrInvalid, p.Iss)
	}
	if p.Iss != st.cfg.Issuer {
		return nil, fmt.Errorf("%w: issuer", ErrInvalid)
	}
	audience := st.cfg.Signals.Audience
	if audience == "" {
		audience = defaultAudience
	}
	if audience == "" || !audienceContains(p.Aud, audience) {
		return nil, fmt.Errorf("%w: the SET is not for %q", ErrInvalid, audience)
	}
	now := v.now()
	if p.Iat == nil {
		return nil, fmt.Errorf("%w: the SET has no issue time", ErrInvalid)
	}
	iat := time.Unix(*p.Iat, 0).UTC()
	if now.Add(skew).Before(iat) || now.Sub(iat) > SETMaxAge {
		return nil, fmt.Errorf("%w: the SET was issued at %s, outside the window it is accepted in", ErrInvalid, iat.Format(time.RFC3339))
	}
	var d struct {
		Events map[string]json.RawMessage `json:"events"`
		SubID  json.RawMessage            `json:"sub_id"`
		Toe    *int64                     `json:"toe"`
	}
	if err := json.Unmarshal(raw, &d); err != nil || len(d.Events) == 0 || len(d.Events) > 8 {
		return nil, fmt.Errorf("%w: the SET carries no events", ErrInvalid)
	}
	jti := jtiOf(p.Jti)
	if jti == "" || len(jti) > 256 {
		return nil, fmt.Errorf("%w: the SET has no usable jti", ErrInvalid)
	}
	set := &SET{Issuer: p.Iss, JTI: jti, IssuedAt: iat, Events: d.Events, toe: d.Toe}
	subject := d.SubID
	if len(subject) == 0 {
		// Earlier CAEP drafts put the subject inside the event.
		for _, ev := range d.Events {
			var e struct {
				Subject json.RawMessage `json:"subject"`
			}
			if json.Unmarshal(ev, &e) == nil && len(e.Subject) > 0 {
				subject = e.Subject
				break
			}
		}
	}
	set.Subject, set.SubjectFormat = subjectOf(subject, p.Iss)
	return set, nil
}

// subjectOf reads a subject identifier (RFC 9493): an iss_sub one is the
// issuer's own only when its iss is that issuer; an opaque one is taken at
// the issuer. Anything else names no subject PAMvMCP can act on.
func subjectOf(raw json.RawMessage, issuer string) (string, string) {
	var id struct {
		Format string `json:"format"`
		Iss    string `json:"iss"`
		Sub    string `json:"sub"`
		ID     string `json:"id"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &id) != nil {
		return "", ""
	}
	switch id.Format {
	case "iss_sub":
		if id.Iss == issuer && validUser(id.Sub) == nil {
			return id.Sub, id.Format
		}
	case "opaque":
		if validUser(id.ID) == nil {
			return id.ID, id.Format
		}
	}
	return "", id.Format
}
