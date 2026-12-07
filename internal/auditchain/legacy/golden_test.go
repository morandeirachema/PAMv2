package legacy

import (
	"encoding/hex"
	"testing"

	"github.com/morandeirachema/pamv2/internal/store"
)

// TestTheOldBrokerChainFormatHolds pins the format of the chain the server's
// own broker wrote until PAMv2's Phase 5 (a JSON object of six fields under
// the HMAC, actor_chain included): the HMACs of a fixed chain under a fixed
// key. Nothing writes that chain any more; a change here would make the
// archived one read as tampered.
func TestTheOldBrokerChainFormatHolds(t *testing.T) {
	key := make([]byte, KeySize)
	for i := range key {
		key[i] = byte(255 - i)
	}
	c := &Chain{key: key}
	want := []string{
		"54555cfac27ddf041b43940c8fd99406e636edd8ba18af925f4942aeac7c2226",
		"fae203c2cb7c5a9e806c7d05047eeb19ab6a69ed41e076bad1612b842c5ae9b3",
		"104f081a38313a9f8693ca1de3f9b573141075d55423a9f9c2864c4bd3705397",
	}
	var prev []byte
	for i, ev := range []store.BrokerAuditEvent{
		{Actor: "deploy-bot", OnBehalfOf: "alice", Action: "broker.tool_call.executed", Detail: "tool:ssh_exec target:web-01", Scope: "target:web-01:exec"},
		{Actor: "deploy-bot", OnBehalfOf: "alice", ActorChain: "deploy-bot>helper", Action: "broker.tool_call.denied", Detail: "rule:deny-prod"},
		{Actor: "system", Action: CheckpointAction, Detail: `{"last_id":2}`},
	} {
		h := c.mac(prev, ev)
		if got := hex.EncodeToString(h); got != want[i] {
			t.Fatalf("row %d: HMAC %s, want %s", i+1, got, want[i])
		}
		prev = h
	}
}
