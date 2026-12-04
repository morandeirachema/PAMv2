package api_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// whoIsDownAfter answers who a session's user is `left` more times, then
// cannot: it stands for a store that fails between two reads.
type whoIsDownAfter struct {
	*memstore.Memstore
	left *atomic.Int64
}

func (w whoIsDownAfter) UserBySubject(ctx context.Context, issuer, subject string) (*store.User, error) {
	if w.left.Add(-1) < 0 {
		return nil, errors.New("store unreachable")
	}
	return w.Memstore.UserBySubject(ctx, issuer, subject)
}

// TestALinkOutlivesAnUncheckedRefusal (gap G60): while the store cannot say
// who a call was made for, a decision link is refused without being spent,
// and told that it still works, as it is while the kill switch is engaged.
// The same link then decides once the store answers. If the store fails only
// after the link was spent, the human is told the link is spent and where
// to decide instead, not to try again.
func TestALinkOutlivesAnUncheckedRefusal(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	left := &atomic.Int64{}
	left.Store(1 << 30)
	r.broker.WithApproval(whoIsDownAfter{r.st, left}, r.vault, time.Hour)
	r.bind("dana", danaSub)
	dana := r.as(danaSub)
	restart := map[string]any{"target": "web", "command": "systemctl restart nginx"}
	approve := url.Values{"decision": {"approve"}}

	parked := call(r.mcpHarness, dana, "ssh_exec", restart)
	callID := parked["call_id"].(string)
	bobLink := linkOf(r.card(callID), "bob")
	if bobLink == "" {
		t.Fatal("bob was given no link")
	}

	// The store cannot say who the call was made for: nothing is decided,
	// nothing is spent, and the human is told the link still works.
	left.Store(0)
	code, page := hit(t, r.srv.URL, "POST", bobLink, approve, nil, "")
	if code != 503 || !strings.Contains(page, "nothing was decided") || !strings.Contains(page, "This link still works") {
		t.Fatalf("while the store is down: %d %s", code, page)
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalRefused, "reason:four-eyes-unchecked via:link"); n != 1 {
		t.Fatalf("%d refusals recorded for bob's link, want 1", n)
	}
	if code, _ := hit(t, r.srv.URL, "GET", bobLink, nil, nil, ""); code != 200 {
		t.Fatalf("the link's page after the refusal: %d", code)
	}
	if n := len(r.ssh.Commands()); n != 0 {
		t.Fatalf("the host ran %d commands", n)
	}

	// The store answers again: the same link decides.
	left.Store(1 << 30)
	code, page = hit(t, r.srv.URL, "POST", bobLink, approve, nil, "")
	if code != 200 || !strings.Contains(page, "APPROVED by bob") || len(r.ssh.Commands()) != 1 {
		t.Fatalf("the same link once the store answered: %d %s", code, page)
	}

	// A store that fails after the link was spent: the link cannot be given
	// back, and the human is told so and sent to the console.
	parked = call(r.mcpHarness, dana, "ssh_exec", restart)
	callID = parked["call_id"].(string)
	bobLink = linkOf(r.card(callID), "bob")
	left.Store(1) // the check before the spend answers; Decide's does not
	code, page = hit(t, r.srv.URL, "POST", bobLink, approve, nil, "")
	if code != 503 || !strings.Contains(page, "nothing was decided") || !strings.Contains(page, "This link is spent") || strings.Contains(page, "try again") {
		t.Fatalf("when the store fails after the spend: %d %s", code, page)
	}
	if _, err := r.st.GetParkedCall(t.Context(), callID); err != nil {
		t.Fatalf("the call is no longer waiting: %v", err)
	}
	left.Store(1 << 30)
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, nil, nil), 200)
	if n := len(r.ssh.Commands()); n != 2 {
		t.Fatalf("the host ran %d commands, want 2", n)
	}
}
