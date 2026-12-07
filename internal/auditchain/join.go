package auditchain

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// JoinedAction is the action of a row where another chain joins this one: the
// joining row names that chain's last row and its HMAC (PAMv2's Phase 6, where
// the agent broker's chain joins the server's one trail in pam-server).
const JoinedAction = "audit.trail_joined"

// JoinField is how a joining row's detail names the head of the chain that
// joins: its last row's id and HMAC.
func JoinField(lastID int64, head []byte) string {
	return fmt.Sprintf("broker_chain_before:%d:%s", lastID, hex.EncodeToString(head))
}

// Joins reports whether a row (its action and detail) is a joining row that
// names prevID and prevHMAC as the head of the chain joining: the link from
// the joining chain's last row to it, which its own prev_hash does not make.
func Joins(action, detail string, prevID int64, prevHMAC []byte) bool {
	return action == JoinedAction && strings.Contains(" "+detail+" ", " "+JoinField(prevID, prevHMAC)+" ")
}
