package auditchain

import (
	"encoding/hex"
	"testing"
)

// goldenEvents are the rows the golden chain is made of: one without a run,
// one with, one with only a client.
func goldenEvents() []Event {
	return []Event{
		{Actor: "bot", OnBehalfOf: "alice", Action: "broker.tool_call.requested", Detail: `target:"web-01" tool:ssh_exec`, Scope: "web-01"},
		{Actor: "bot", OnBehalfOf: "alice", Action: "broker.tool_call.executed", Detail: "exit:0", Scope: "web-01", SessionID: "run-1", Client: "claude-code/2.1"},
		{Actor: "bot", Action: "broker.tool_call.denied", Detail: "rule:none", Client: "agent/0.1"},
	}
}

// TestTheChainFormatHolds pins the chain's format on disk (PAMv2's Phase 6):
// the HMACs of a fixed chain under a fixed key, as the agent broker wrote them
// before the library was one. A change to what an HMAC covers, or how, fails
// here instead of making every chain written before read as tampered.
func TestTheChainFormatHolds(t *testing.T) {
	key := make([]byte, KeySize)
	for i := range key {
		key[i] = byte(i)
	}
	c := &Chain{key: key}
	want := []string{
		"8104cce7d76ed8c3b878abffee6bca578d22207f239abca5eda2cdfd8de05f54",
		"ae288aafc0a7461fd7167aff728a6690d651a582213e41e8f221d3f59316dedf",
		"30d3edb08532c42ef22427194f3826449e0c658a8b5812f8ed813e25e37fe1f6",
	}
	var prev []byte
	for i, ev := range goldenEvents() {
		h := c.mac(prev, ev)
		if got := hex.EncodeToString(h); got != want[i] {
			t.Fatalf("row %d: HMAC %s, want %s", i+1, got, want[i])
		}
		prev = h
	}
}
