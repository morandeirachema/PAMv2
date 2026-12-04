package authzen_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/authzen"
	"github.com/morandeirachema/pamv2/agentbroker/internal/authzen/authzentest"
)

const token = "the-bearer-of-the-enforcement-point"

var question = authzen.Request{
	Subject:  authzen.Entity{Type: "identity", ID: "alice"},
	Action:   authzen.Action{Name: "tools/call"},
	Resource: authzen.Entity{Type: "tool", ID: "ssh_exec"},
	Context:  map[string]any{"agent": "copilot"},
}

func tokenFile(t *testing.T, tok string) string {
	t.Helper()
	f := t.TempDir() + "/token"
	if err := os.WriteFile(f, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func client(t *testing.T, cfg authzen.Config) *authzen.Client {
	t.Helper()
	c, err := authzen.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestEvaluate: the question is posted to the endpoint the decision point's
// metadata names, with the bearer and an identifier of its own, and the
// boolean is read back with the administrator's reason.
func TestEvaluate(t *testing.T) {
	p := authzentest.Start(t, token)
	p.EvaluateAt("/custom/evaluate")
	file := tokenFile(t, token)
	now := time.Now()
	c := client(t, authzen.Config{URL: p.URL, TokenFile: file, Clock: func() time.Time { return now }})
	ctx := context.Background()
	d, err := c.Evaluate(ctx, question)
	if err != nil || !d.Permit || len(d.RequestID) != 32 || d.Reason != "" {
		t.Fatalf("a permit: %+v %v", d, err)
	}
	got := p.Asked()
	if len(got) != 1 || got[0].Path != "/custom/evaluate" || got[0].RequestID != d.RequestID ||
		got[0].Subject.Type != "identity" || got[0].Subject.ID != "alice" || got[0].Action.Name != "tools/call" ||
		got[0].Resource.Type != "tool" || got[0].Resource.ID != "ssh_exec" || got[0].Context["agent"] != "copilot" {
		t.Fatalf("the question as the decision point read it: %+v", got)
	}
	// A denial, with the reason an administrator reads: an object, or text.
	p.Deny(map[string]any{"403": "Request failed policy C076E82F"})
	d2, err := c.Evaluate(ctx, question)
	if err != nil || d2.Permit || d2.Reason != `{"403":"Request failed policy C076E82F"}` || d2.RequestID == d.RequestID {
		t.Fatalf("a denial: %+v %v", d2, err)
	}
	p.Deny("outside working hours")
	if d, _ := c.Evaluate(ctx, question); d.Permit || d.Reason != "outside working hours" {
		t.Fatalf("a denial with a reason in text: %+v", d)
	}
	p.Deny(strings.Repeat("x", 5000))
	if d, _ := c.Evaluate(ctx, question); d.Permit || len([]rune(d.Reason)) != 513 {
		t.Fatalf("a reason out of bounds: %d runes", len([]rune(d.Reason)))
	}
	// The metadata is read once for all of that, and again when it is old.
	if n := p.MetadataFetches(); n != 1 {
		t.Fatalf("the metadata was read %d times for 4 questions", n)
	}
	now = now.Add(61 * time.Minute)
	p.Decide(nil)
	if _, err := c.Evaluate(ctx, question); err != nil || p.MetadataFetches() != 2 {
		t.Fatalf("after an hour: %v, %d reads", err, p.MetadataFetches())
	}
	// A rotated token applies to the next question; a wrong one is no answer.
	if err := os.WriteFile(file, []byte("another-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := c.Evaluate(ctx, question); err == nil || d.Permit {
		t.Fatalf("with a bearer the decision point does not know: %+v %v", d, err)
	}
	p.Token = "another-token"
	if d, err := c.Evaluate(ctx, question); err != nil || !d.Permit {
		t.Fatalf("with the rotated bearer: %+v %v", d, err)
	}
	// A question that is not one is not sent.
	before := len(p.Asked())
	for _, bad := range []authzen.Request{
		{Action: question.Action, Resource: question.Resource},
		{Subject: question.Subject, Resource: question.Resource},
		{Subject: question.Subject, Action: question.Action},
		{Subject: authzen.Entity{Type: "identity"}, Action: question.Action, Resource: question.Resource},
	} {
		if d, err := c.Evaluate(ctx, bad); err == nil || d.Permit {
			t.Fatalf("an incomplete question was answered: %+v", d)
		}
	}
	if len(p.Asked()) != before {
		t.Fatal("an incomplete question was sent")
	}
}

// TestWithoutMetadata: a decision point that publishes none is asked at the
// default path under its identifier, path included.
func TestWithoutMetadata(t *testing.T) {
	p := authzentest.Start(t, "")
	p.NoMetadata(true)
	ctx := context.Background()
	if d, err := client(t, authzen.Config{URL: p.URL}).Evaluate(ctx, question); err != nil || !d.Permit || p.Asked()[0].Path != "/access/v1/evaluation" {
		t.Fatalf("at the root: %+v %v", d, err)
	}
	if d, err := client(t, authzen.Config{URL: p.URL + "/tenant1/"}).Evaluate(ctx, question); err != nil || !d.Permit || p.Asked()[1].Path != "/tenant1/access/v1/evaluation" {
		t.Fatalf("under a path: %+v %v %+v", d, err, p.Asked())
	}
	// With metadata, a decision point under a path is read at the well-known
	// string inserted before the path, and must say it is that one.
	p.NoMetadata(false)
	if d, err := client(t, authzen.Config{URL: p.URL + "/tenant1"}).Evaluate(ctx, question); err != nil || !d.Permit {
		t.Fatalf("with metadata under a path: %+v %v", d, err)
	}
}

// TestAnswersThatAreNoDecision: whatever is not a 200 carrying a boolean
// decision for this request is an error, and never a permit.
func TestAnswersThatAreNoDecision(t *testing.T) {
	p := authzentest.Start(t, token)
	c := client(t, authzen.Config{URL: p.URL, TokenFile: tokenFile(t, token), Timeout: 300 * time.Millisecond})
	ctx := context.Background()
	refused := func(name string) {
		t.Helper()
		d, err := c.Evaluate(ctx, question)
		if err == nil || d.Permit {
			t.Errorf("%s: %+v %v", name, d, err)
		}
		if err != nil && (strings.Contains(err.Error(), token) || strings.Contains(err.Error(), p.URL)) {
			t.Errorf("%s: the error carries the bearer or the address: %v", name, err)
		}
	}
	for name, a := range map[string]struct {
		status int
		body   string
	}{
		"a bad request":               {400, `bad request`},
		"an unauthorized":             {401, `{"decision":true}`},
		"a forbidden":                 {403, `{"decision":true}`},
		"a server error":              {500, `{"decision":true}`},
		"a redirect":                  {302, `{"decision":true}`},
		"a 201":                       {201, `{"decision":true}`},
		"no decision":                 {200, `{"context":{}}`},
		"a decision in text":          {200, `{"decision":"true"}`},
		"a decision that is a number": {200, `{"decision":1}`},
		"a null decision":             {200, `{"decision":null}`},
		"an empty body":               {200, ``},
		"no JSON":                     {200, `<html>true</html>`},
		"an array":                    {200, `[{"decision":true}]`},
		"an answer out of bounds":     {200, `{"decision":true,"context":{"pad":"` + strings.Repeat("x", 70000) + `"}}`},
		"a decision and then a megabyte of nothing": {200, `{"decision":true}` + strings.Repeat(" ", 1<<20)},
	} {
		p.AnswerRaw(a.status, a.body)
		refused(name)
	}
	// Unknown members are ignored, as the specification has it.
	p.AnswerRaw(200, `{"decision":true,"new_member":{"x":1},"context":{"other":[1,2]}}`)
	if d, err := c.Evaluate(ctx, question); err != nil || !d.Permit {
		t.Fatalf("an answer with members nobody defined: %+v %v", d, err)
	}
	p.AnswerRaw(0, "")
	// An answer that names another request is not this one's; one that
	// names none is taken.
	p.EchoRequestID("another-request")
	refused("an answer to another request")
	p.EchoRequestID("-")
	if d, err := c.Evaluate(ctx, question); err != nil || !d.Permit {
		t.Fatalf("an answer that names no request: %+v %v", d, err)
	}
	p.EchoRequestID("")
	// A decision point that sends PAMvMCP elsewhere is not answering, however
	// willing the other place is.
	elsewhere := authzentest.Start(t, "")
	p.Redirect(elsewhere.URL + authzen.DefaultPath)
	refused("a redirect to a decision point that permits")
	if n := len(elsewhere.Asked()); n != 0 {
		t.Fatalf("the question followed a redirect: %d asked elsewhere", n)
	}
	p.Redirect("")
	// A bearer that cannot be read asks nothing, even of a decision point
	// that would answer anybody.
	for name, file := range map[string]string{"a token file that is not there": t.TempDir() + "/missing", "an empty token file": tokenFile(t, "")} {
		if d, err := client(t, authzen.Config{URL: elsewhere.URL, TokenFile: file}).Evaluate(ctx, question); err == nil || d.Permit || len(elsewhere.Asked()) != 0 {
			t.Fatalf("%s: %+v %v, %d asked", name, d, err, len(elsewhere.Asked()))
		}
	}
	// Slower than the bound; then gone.
	p.Delay(2 * time.Second)
	refused("a decision point slower than the bound")
	p.Delay(0)
	if d, err := c.Evaluate(ctx, question); err != nil || !d.Permit {
		t.Fatalf("back in time: %+v %v", d, err)
	}
	p.Stop()
	refused("a decision point that is down")
}

// TestMetadataRefusals: a metadata document for another decision point, or
// one that names an endpoint elsewhere, is not used, and nothing is asked;
// a failure is not remembered.
func TestMetadataRefusals(t *testing.T) {
	p := authzentest.Start(t, token)
	c := client(t, authzen.Config{URL: p.URL, TokenFile: tokenFile(t, token)})
	ctx := context.Background()
	for name, tamper := range map[string]func(doc map[string]any){
		"for another decision point": func(doc map[string]any) { doc["policy_decision_point"] = "https://pdp.evil.example" },
		"for this one and a slash":   func(doc map[string]any) { doc["policy_decision_point"] = p.URL + "/" },
		"an endpoint on another host": func(doc map[string]any) {
			doc["access_evaluation_endpoint"] = "https://pdp.evil.example/access/v1/evaluation"
		},
		"an endpoint on another port": func(doc map[string]any) {
			doc["access_evaluation_endpoint"] = "http://127.0.0.1:1/access/v1/evaluation"
		},
		"an endpoint with a query":     func(doc map[string]any) { doc["access_evaluation_endpoint"] = p.URL + "/access/v1/evaluation?x=1" },
		"no evaluation endpoint":       func(doc map[string]any) { delete(doc, "access_evaluation_endpoint") },
		"no decision point identifier": func(doc map[string]any) { delete(doc, "policy_decision_point") },
	} {
		p.TamperMetadata(tamper)
		if d, err := c.Evaluate(ctx, question); err == nil || d.Permit {
			t.Errorf("%s: %+v %v", name, d, err)
		}
	}
	// Metadata that cannot be read is not metadata that is not there: the
	// default path is for a decision point that publishes none.
	p.TamperMetadata(nil)
	for _, code := range []int{500, 503, 401, 302} {
		p.MetadataStatus(code)
		if d, err := c.Evaluate(ctx, question); err == nil || d.Permit {
			t.Errorf("metadata that answers %d: %+v %v", code, d, err)
		}
	}
	p.MetadataStatus(0)
	if n := len(p.Asked()); n != 0 {
		t.Fatalf("%d questions were sent on metadata that must not be used", n)
	}
	p.TamperMetadata(nil)
	if d, err := c.Evaluate(ctx, question); err != nil || !d.Permit {
		t.Fatalf("once the metadata is right: %+v %v", d, err)
	}
}

// TestDecisionPointURL: https, or http on a loopback host; nothing a bearer
// could follow elsewhere.
func TestDecisionPointURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://pdp.example.com":          true,
		"https://pdp.example.com/tenant1":  true,
		"http://127.0.0.1:8181":            true,
		"http://localhost:8181/v1":         true,
		"http://[::1]:8181":                true,
		"http://pdp.example.com":           false,
		"http://10.0.0.5:8181":             false,
		"https://user:pw@pdp.example.com":  false,
		"https://pdp.example.com?tenant=1": false,
		"https://pdp.example.com/#frag":    false,
		"https://pdp.example.com/?":        false,
		"pdp.example.com":                  false,
		"ftp://pdp.example.com":            false,
		"":                                 false,
	} {
		if err := authzen.ValidURL(raw); (err == nil) != ok {
			t.Errorf("%q: %v", raw, err)
		}
		if _, err := authzen.New(authzen.Config{URL: raw}); (err == nil) != ok {
			t.Errorf("New(%q): %v", raw, err)
		}
	}
	if _, err := authzen.New(authzen.Config{URL: "https://pdp.example.com", CAFile: t.TempDir() + "/missing"}); err == nil {
		t.Fatal("a ca file that is not there was accepted")
	}
	bad := t.TempDir() + "/ca"
	_ = os.WriteFile(bad, []byte("not a certificate"), 0o600)
	if _, err := authzen.New(authzen.Config{URL: "https://pdp.example.com", CAFile: bad}); err == nil {
		t.Fatal("a ca file with no certificate was accepted")
	}
	// The wire form of a question is the specification's.
	raw, _ := json.Marshal(question)
	if string(raw) != `{"subject":{"type":"identity","id":"alice"},"action":{"name":"tools/call"},"resource":{"type":"tool","id":"ssh_exec"},"context":{"agent":"copilot"}}` {
		t.Fatalf("the question on the wire: %s", raw)
	}
}
