// Package authzentest is an in-process AuthZEN policy decision point: it
// answers the access evaluation API as the specification has it, to a
// policy enforcement point that presents its bearer, and can be made to
// misbehave in each way a test needs.
package authzentest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/authzen"
)

// Asked is one evaluation request as the decision point received it.
type Asked struct {
	authzen.Request
	RequestID string
	Path      string
}

// PDP is the decision point.
type PDP struct {
	URL   string
	Token string

	mu       sync.Mutex
	decide   func(authzen.Request) (bool, any)
	asked    []Asked
	metadata func(doc map[string]any)
	noMeta   bool
	metaHits int
	status   int
	raw      string
	echo     string
	path     string
	delay    time.Duration
	redirect string
	metaCode int
	srv      *httptest.Server
}

// Start runs a decision point that permits everything, wants the bearer
// token ("" wants none) and publishes metadata.
func Start(t *testing.T, token string) *PDP {
	t.Helper()
	p := &PDP{Token: token, path: authzen.DefaultPath}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+authzen.WellKnown, p.serveMetadata)
	mux.HandleFunc("GET "+authzen.WellKnown+"/{rest...}", p.serveMetadata)
	mux.HandleFunc("POST /", p.evaluate)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	p.URL = p.srv.URL
	return p
}

// Stop takes the decision point down: nothing answers at its address.
func (p *PDP) Stop() { p.srv.Close() }

// Decide sets what the decision point answers: the decision, and a
// reason_admin when it is not nil. nil permits everything.
func (p *PDP) Decide(f func(authzen.Request) (bool, any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decide = f
}

// Deny makes it deny everything, with a reason.
func (p *PDP) Deny(reason any) {
	p.Decide(func(authzen.Request) (bool, any) { return false, reason })
}

// Asked lists the evaluations it received, in order.
func (p *PDP) Asked() []Asked {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Asked(nil), p.asked...)
}

// MetadataFetches counts the reads of the metadata document.
func (p *PDP) MetadataFetches() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.metaHits
}

// NoMetadata makes the decision point publish no metadata (a 404).
func (p *PDP) NoMetadata(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.noMeta = on
}

// TamperMetadata edits the metadata document (nil stops).
func (p *PDP) TamperMetadata(f func(doc map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.metadata = f
}

// EvaluateAt moves the evaluation endpoint the metadata names to path.
func (p *PDP) EvaluateAt(path string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.path = path
}

// AnswerRaw makes every evaluation answer status with body as it is ("" and
// 0 stop); EchoRequestID makes the answer name id as its request ("" echoes
// the request's own, "-" names none); Delay makes every evaluation wait.
func (p *PDP) AnswerRaw(status int, body string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.raw = status, body
}

func (p *PDP) EchoRequestID(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.echo = id
}

// Redirect makes every evaluation answer a 307 to another address ("" stops).
func (p *PDP) Redirect(to string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.redirect = to
}

// MetadataStatus makes the metadata document answer a status of its own (0
// stops).
func (p *PDP) MetadataStatus(code int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.metaCode = code
}

func (p *PDP) Delay(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.delay = d
}

func (p *PDP) serveMetadata(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.metaHits++
	no, tamper, path, code := p.noMeta, p.metadata, p.path, p.metaCode
	p.mu.Unlock()
	if code != 0 {
		http.Error(w, "metadata unavailable", code)
		return
	}
	if no {
		http.NotFound(w, r)
		return
	}
	id := p.URL
	if rest := r.PathValue("rest"); rest != "" {
		id += "/" + rest
	}
	doc := map[string]any{"policy_decision_point": id, "access_evaluation_endpoint": p.URL + path}
	if tamper != nil {
		tamper(doc)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

func (p *PDP) evaluate(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	delay := p.delay
	p.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.redirect != "" {
		http.Redirect(w, r, p.redirect, http.StatusTemporaryRedirect)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if p.Token != "" && r.Header.Get("Authorization") != "Bearer "+p.Token {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != p.path && !strings.HasSuffix(r.URL.Path, authzen.DefaultPath) {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req authzen.Request
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Whatever arrived is on record, a question that is not one included.
	id := r.Header.Get(authzen.HeaderRequestID)
	p.asked = append(p.asked, Asked{Request: req, RequestID: id, Path: r.URL.Path})
	if req.Subject.Type == "" || req.Subject.ID == "" || req.Action.Name == "" || req.Resource.Type == "" || req.Resource.ID == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if p.echo == "-" {
		id = ""
	} else if p.echo != "" {
		id = p.echo
	}
	if id != "" {
		w.Header().Set(authzen.HeaderRequestID, id)
	}
	w.Header().Set("Content-Type", "application/json")
	if p.status != 0 {
		w.WriteHeader(p.status)
		_, _ = io.WriteString(w, p.raw)
		return
	}
	permit, reason := true, any(nil)
	if p.decide != nil {
		permit, reason = p.decide(req)
	}
	ans := map[string]any{"decision": permit}
	if reason != nil {
		ans["context"] = map[string]any{"reason_admin": reason, "reason_user": "ask your administrator"}
	}
	_ = json.NewEncoder(w).Encode(ans)
}
