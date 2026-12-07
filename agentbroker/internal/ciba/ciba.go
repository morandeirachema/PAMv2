// Package ciba is PAMvMCP as a client of OpenID Connect Client-Initiated
// Backchannel Authentication (CIBA Core 1.0, Final), in poll mode (Phase 67):
// it asks an identity provider to have one named human authenticate on their
// own device, and polls the provider's token endpoint for the ID token that
// says they did.
//
// This package is the provider's half: its discovery document, the
// authentication request and the token request, each read strictly. Whom to
// ask, what an answer decides and who it must be from are the api's; the ID
// token is verified by jwtid, with the keys the front door already holds for
// the issuer.
package ciba

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthcc"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin"
)

const (
	// GrantType is the token request's grant (CIBA Core §4).
	GrantType = "urn:openid:params:grant-type:ciba"
	// DefaultInterval is the wait between polls when the provider names
	// none, and SlowDownStep what a `slow_down` adds to it (§7.3, §11).
	DefaultInterval = 5 * time.Second
	SlowDownStep    = 5 * time.Second
	// MaxInterval bounds the interval a provider can impose: a request is
	// never parked by its provider for longer between two polls.
	MaxInterval = 5 * time.Minute
	// MaxBinding bounds the binding message, and bindingChars is its
	// alphabet: the narrowest a provider read documents (64 characters;
	// letters, digits and these marks, no space), so one message is
	// acceptable to all of them.
	MaxBinding   = 64
	bindingChars = "+-_.,:#"
	// maxDocument bounds the discovery document and each answer; maxURL an
	// endpoint the provider names; maxAuthReqID the identifier it issues.
	maxDocument  = 256 << 10
	maxURL       = 2048
	maxAuthReqID = 1024
	modePoll     = "poll"
)

// Provider is what discovery found: where a request is made and where its
// answer is polled for.
type Provider struct {
	Issuer      string
	Backchannel string
	Token       string
	AuthMethods []string
}

// Refused is a provider's own answer that it will not do what was asked: the
// `error` of its JSON body and the HTTP status that carried it. Anything
// else that goes wrong (the network, a 5xx, an answer that is no JSON) is a
// plain error, and may mend.
type Refused struct {
	Code   string
	Status int
}

func (e *Refused) Error() string {
	return fmt.Sprintf("ciba: the provider refused (%s, HTTP %d)", e.Code, e.Status)
}

// Discover reads the provider's discovery document and holds it to the
// issuer and to this flow: a document for another issuer, without a
// backchannel authentication endpoint or a token endpoint PAMvMCP would
// fetch, or that does not offer the poll delivery mode, is refused.
func Discover(ctx context.Context, c jwtid.SignInClient) (*Provider, error) {
	if c.HTTP == nil || !jwtid.WebURL(c.Issuer) {
		return nil, errors.New("ciba: the issuer is not one the agent broker can reach")
	}
	if !c.Backchannel || c.ClientSecret == "" {
		return nil, errors.New("ciba: the issuer declares no backchannel, or no client secret to make a request with")
	}
	where := strings.TrimRight(c.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, where, nil)
	if err != nil {
		return nil, fmt.Errorf("ciba: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ciba: the discovery document at %s could not be read", where)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxDocument))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ciba: the discovery document at %s answered HTTP %d", where, resp.StatusCode)
	}
	var doc struct {
		Issuer      string   `json:"issuer"`
		Backchannel string   `json:"backchannel_authentication_endpoint"`
		Token       string   `json:"token_endpoint"`
		Modes       []string `json:"backchannel_token_delivery_modes_supported"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("ciba: the discovery document at %s is not a JSON document", where)
	}
	switch {
	case doc.Issuer != c.Issuer:
		return nil, fmt.Errorf("ciba: the discovery document at %s is for issuer %q", where, clip(doc.Issuer))
	case !endpoint(doc.Backchannel) || !endpoint(doc.Token):
		return nil, fmt.Errorf("ciba: the discovery document at %s names no usable backchannel_authentication_endpoint and token_endpoint (https, or http on loopback)", where)
	case !slices.Contains(doc.Modes, modePoll):
		// REQUIRED metadata (§4): a provider that does not list it does not
		// offer the flow, whatever endpoint it names.
		return nil, fmt.Errorf("ciba: the provider at %s does not offer the poll delivery mode", c.Issuer)
	}
	return &Provider{Issuer: c.Issuer, Backchannel: doc.Backchannel, Token: doc.Token, AuthMethods: doc.AuthMethods}, nil
}

func endpoint(raw string) bool { return raw != "" && len(raw) <= maxURL && jwtid.WebURL(raw) }

// Hint is the `login_hint` that names subject to the provider, in the form
// the issuer declares: the subject itself, or the iss_sub object.
func Hint(c jwtid.SignInClient, subject string) string {
	if c.BackchannelHint == jwtid.HintIssSub {
		b, _ := json.Marshal(struct {
			Format string `json:"format"`
			Iss    string `json:"iss"`
			Sub    string `json:"sub"`
		}{"iss_sub", c.Issuer, subject})
		return string(b)
	}
	return subject
}

// BindingMessage is what both devices show to tie the question to its call:
// the parts joined by a colon, every character outside the alphabet
// replaced, bounded.
func BindingMessage(parts ...string) string {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteByte(':')
		}
		for _, r := range p {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(bindingChars, r):
				b.WriteRune(r)
			default:
				b.WriteByte('.')
			}
		}
	}
	s := b.String()
	if len(s) > MaxBinding {
		s = s[:MaxBinding]
	}
	return s
}

// Asked is a provider's acknowledgement of a request (§7.3).
type Asked struct {
	AuthReqID string
	ExpiresIn time.Duration
	Interval  time.Duration
}

// Ask makes one authentication request (§7.1): the provider is to have the
// human it knows as subject authenticate, showing them binding, within
// expiry. The acknowledgement is read strictly: an auth_req_id out of the
// specification's alphabet, or no positive lifetime, is no acknowledgement.
func Ask(ctx context.Context, c jwtid.SignInClient, p *Provider, subject, binding string, expiry time.Duration) (*Asked, error) {
	if subject == "" {
		return nil, errors.New("ciba: nobody to ask")
	}
	form := url.Values{"scope": {"openid"}, "login_hint": {Hint(c, subject)}}
	if binding != "" {
		form.Set("binding_message", binding)
	}
	if secs := int64(expiry / time.Second); secs > 0 {
		form.Set("requested_expiry", strconv.FormatInt(secs, 10))
	}
	body, status, err := post(ctx, c, p, p.Backchannel, form)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, refusal(body, status, "the backchannel authentication endpoint")
	}
	var ack struct {
		AuthReqID string   `json:"auth_req_id"`
		ExpiresIn *float64 `json:"expires_in"`
		Interval  *float64 `json:"interval"`
	}
	if err := json.Unmarshal(body, &ack); err != nil {
		return nil, errors.New("ciba: the backchannel authentication endpoint answered no JSON document")
	}
	switch {
	case !validAuthReqID(ack.AuthReqID):
		return nil, errors.New("ciba: the provider acknowledged with no usable auth_req_id")
	case ack.ExpiresIn == nil || *ack.ExpiresIn < 1 || *ack.ExpiresIn > 1e9:
		return nil, errors.New("ciba: the provider acknowledged with no positive expires_in")
	}
	a := &Asked{AuthReqID: ack.AuthReqID, ExpiresIn: time.Duration(*ack.ExpiresIn) * time.Second, Interval: DefaultInterval}
	if ack.Interval != nil {
		a.Interval = Bound(time.Duration(*ack.Interval * float64(time.Second)))
	}
	return a, nil
}

// Bound holds an interval a provider named to what PAMvMCP will wait: not
// less than a second, not more than MaxInterval.
func Bound(d time.Duration) time.Duration {
	return min(max(d, time.Second), MaxInterval)
}

// validAuthReqID is the alphabet of §7.3, bounded.
func validAuthReqID(s string) bool {
	if s == "" || len(s) > maxAuthReqID {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// Status is what one poll learned.
type Status int

const (
	// Pending: the human has not answered; poll again after the interval.
	Pending Status = iota
	// SlowDown: as Pending, and the interval grows.
	SlowDown
	// Answered: the human authenticated; the answer carries the ID token.
	Answered
	// Declined: the provider says the human refused, or let it lapse.
	Declined
	// Over: the request can no longer be answered (expired, unknown, the
	// client refused): no further poll may be made for it.
	Over
)

// Answer is one poll's result. Interval is the wait a `slow_down` states,
// when it states one; Code the provider's `error` for Declined and Over.
type Answer struct {
	Status   Status
	IDToken  string
	Interval time.Duration
	Code     string
}

// Poll asks the token endpoint once for the answer to a request (§10.1). An
// error is the transport's or a server fault: the request stands and may be
// polled again. Everything the provider says of the request itself is an
// Answer.
func Poll(ctx context.Context, c jwtid.SignInClient, p *Provider, authReqID string) (Answer, error) {
	if !validAuthReqID(authReqID) {
		return Answer{Status: Over, Code: "no-auth-req-id"}, nil
	}
	body, status, err := post(ctx, c, p, p.Token, url.Values{"grant_type": {GrantType}, "auth_req_id": {authReqID}})
	if err != nil {
		return Answer{}, errors.New(strings.ReplaceAll(err.Error(), authReqID, "[redacted]"))
	}
	if status == http.StatusOK {
		var ok struct {
			IDToken string `json:"id_token"`
		}
		if json.Unmarshal(body, &ok) != nil || ok.IDToken == "" {
			// Redeemed, and nothing to show for it: the request is spent.
			return Answer{Status: Over, Code: "no-id-token"}, nil
		}
		return Answer{Status: Answered, IDToken: ok.IDToken}, nil
	}
	if status >= 500 {
		return Answer{}, fmt.Errorf("ciba: the token endpoint answered HTTP %d", status)
	}
	var e struct {
		Error    string   `json:"error"`
		Interval *float64 `json:"interval"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error == "" {
		return Answer{}, fmt.Errorf("ciba: the token endpoint answered HTTP %d and no error", status)
	}
	switch e.Error {
	case "authorization_pending":
		return Answer{Status: Pending}, nil
	case "slow_down":
		a := Answer{Status: SlowDown}
		if e.Interval != nil && *e.Interval >= 1 {
			a.Interval = Bound(time.Duration(*e.Interval * float64(time.Second)))
		}
		return a, nil
	case "access_denied":
		return Answer{Status: Declined, Code: e.Error}, nil
	}
	// expired_token, invalid_grant, invalid_request (§11: no further request
	// for the same auth_req_id), invalid_client, unauthorized_client, and
	// whatever else a provider says: this request is over.
	return Answer{Status: Over, Code: clip(e.Error)}, nil
}

// post sends one form with the client authenticated as the provider lists
// and returns the body and the status. An error never carries the secret.
func post(ctx context.Context, c jwtid.SignInClient, p *Provider, where string, form url.Values) ([]byte, int, error) {
	method := oauthlogin.PreferredMethod(p.AuthMethods, true)
	if method == oauthcc.AuthPost {
		form.Set("client_id", c.ClientID)
		form.Set("client_secret", c.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, where, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, fmt.Errorf("ciba: %w", err)
	}
	if method != oauthcc.AuthPost {
		// RFC 6749 §2.3.1: both halves form-urlencoded before the encoding.
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		msg := "ciba: the provider could not be reached: " + err.Error()
		if len(c.ClientSecret) >= 4 {
			msg = strings.ReplaceAll(msg, c.ClientSecret, "[redacted]")
		}
		return nil, 0, errors.New(msg)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxDocument))
	return body, resp.StatusCode, nil
}

// refusal reads a provider's error answer: its `error` as a Refused, or a
// plain error when it is a server fault or names none.
func refusal(body []byte, status int, what string) error {
	var e struct {
		Error string `json:"error"`
	}
	if status >= 500 || json.Unmarshal(body, &e) != nil || e.Error == "" {
		return fmt.Errorf("ciba: %s answered HTTP %d", what, status)
	}
	return &Refused{Code: clip(e.Error), Status: status}
}

// clip bounds a string a provider supplied before it is put in an error.
func clip(s string) string {
	if len(s) > 100 {
		return s[:100] + "…"
	}
	return s
}
