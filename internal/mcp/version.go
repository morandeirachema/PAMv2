package mcp

// Latest is the newest protocol revision this server speaks; Supported lists
// every revision it negotiates, newest first. What "speaks" means here is the
// message layer PAMvMCP implements over the Streamable HTTP transport:
// initialize / notifications/initialized / ping / tools/list / tools/call,
// JSON-RPC batches received (2025-03-26 requires it), the Mcp-Session-Id
// header, and MCP-Protocol-Version on every post-initialize request
// (2025-06-18). Server-initiated streams (GET) are not offered.
const Latest = "2025-06-18"

// Supported is the negotiable set, newest first.
var Supported = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// IsSupported reports whether v is a revision this server speaks.
func IsSupported(v string) bool {
	for _, s := range Supported {
		if s == v {
			return true
		}
	}
	return false
}

// Negotiate answers an initialize request's protocolVersion the way the
// lifecycle section prescribes: the client's revision when the server speaks
// it, otherwise the server's latest, after which the client decides.
func Negotiate(requested string) string {
	if IsSupported(requested) {
		return requested
	}
	return Latest
}
