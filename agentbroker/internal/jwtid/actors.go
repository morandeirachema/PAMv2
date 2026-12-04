package jwtid

import (
	"encoding/json"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// Phase 62 — actors read whole. After a token exchange (RFC 8693 §4.1) a
// token says who is acting for its subject in `act`, and who acted before
// that in the `act` nested inside. The OAuth actor profile names the issuer
// each actor is known at (`act.iss`) and what kind of thing it is
// (`sub_profile`). PAMvMCP reads all of it and decides on one thing only: the
// outermost actor, which is the agent, by its issuer and subject together.
// The actors before it are a record. `may_act`, which says who could be given
// such a token, is the issuer's business and is not read at all.

// MaxActors bounds how deep `act` may nest, the acting one included. A token
// past it is refused: a chain PAMvMCP would record cut short is not the
// chain.
const MaxActors = 8

// MaxActorsBytes bounds the rendered list of earlier actors, which every row
// of a call carries.
const MaxActorsBytes = 1024

// maxActorIssuerLen bounds an actor's issuer: what a binding's issuer may be.
const maxActorIssuerLen = 512

// Actor is one `act` object as the record keeps it.
type Actor struct {
	Sub string `json:"sub"`
	// Iss is the issuer the actor is named at, "" when the token does not
	// say (then it is the token's own).
	Iss string `json:"iss,omitempty"`
	// SubProfile is what the issuer says the actor is (`ai_agent`, `user`,
	// `service`, …). A label: nothing is decided on it.
	SubProfile string `json:"sub_profile,omitempty"`
}

// actorsOf reads a present `act` claim whole: the acting party first, then
// each one it nests. Every level must be an object naming a subject, with an
// issuer and a profile that are strings when they are there; a level that is
// anything else refuses the token rather than ending the list.
func actorsOf(raw json.RawMessage) ([]Actor, error) {
	var out []Actor
	for present(raw) {
		if len(out) == MaxActors {
			return nil, fmt.Errorf("%w: act nests more than %d actors", ErrInvalid, MaxActors)
		}
		var a struct {
			Actor
			Act json.RawMessage `json:"act"`
		}
		if err := json.Unmarshal(raw, &a); err != nil || a.Sub == "" {
			return nil, fmt.Errorf("%w: act names no actor", ErrInvalid)
		}
		if !label(a.Sub, MaxUserLen) || !label(a.Iss, maxActorIssuerLen) || !label(a.SubProfile, 64) {
			return nil, fmt.Errorf("%w: act names an actor the record cannot carry", ErrInvalid)
		}
		out = append(out, a.Actor)
		raw = a.Act
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: act names no actor", ErrInvalid)
	}
	return out, nil
}

// renderActors is the list of earlier actors as every row of the call records
// it: JSON, most recent first, "" for none. One that does not fit refuses the
// token: the record holds the whole chain or the call is not made.
func renderActors(prior []Actor) (string, error) {
	if len(prior) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(prior)
	if err != nil || len(raw) > MaxActorsBytes {
		return "", fmt.Errorf("%w: the token's earlier actors do not fit the record (%d bytes at most)", ErrInvalid, MaxActorsBytes)
	}
	return string(raw), nil
}

// ValidActorIssuer reports whether iss could be the issuer of an actor a
// binding names: what actorsOf admits of an `act.iss`, and not empty.
func ValidActorIssuer(iss string) bool { return iss != "" && label(iss, maxActorIssuerLen) }

// label holds a string from a token to what a row can carry: bounded, valid
// UTF-8, no control characters. "" passes: the claim is optional.
func label(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
