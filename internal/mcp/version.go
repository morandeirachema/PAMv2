package mcp

// Latest is the newest LEGACY revision this server speaks, the one an
// initialize negotiates to (Phase 55 adds the stateless Modern beside it);
// Supported lists every legacy revision it negotiates, newest first. What "speaks" means here is the
// message layer PAMvMCP implements over the Streamable HTTP transport:
// initialize / notifications/initialized / ping / tools/list / tools/call,
// JSON-RPC batches received (2025-03-26 requires it), the Mcp-Session-Id
// header, and MCP-Protocol-Version on every post-initialize request
// (2025-06-18). Server-initiated streams (GET) are not offered. Modern, below,
// is the stateless revision served beside them.
const Latest = "2025-11-25"

// Supported is the negotiable set, newest first. 2025-11-25 (Phase 55) is
// the last revision with initialize; it changes nothing in what PAMvMCP
// serves or asks of an upstream, and requires the Origin check every revision
// asks for (403).
var Supported = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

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

// Modern is the stateless revision (Phase 55): no initialize, no
// Mcp-Session-Id; every request carries its protocol version and the client's
// capabilities in params._meta and is served on its own. A server of an
// earlier revision fails a client of this one, so the front door is dual-era:
// a request in the modern form is served by this revision's rules, an
// initialize by the legacy ones.
const Modern = "2026-07-28"

// IsModern reports whether v is the stateless revision.
func IsModern(v string) bool { return v == Modern }

// AllVersions lists every revision the front door speaks, newest first: the
// modern one, then the legacy ones an initialize negotiates. It is what
// server/discover and an UnsupportedProtocolVersionError advertise.
func AllVersions() []string { return append([]string{Modern}, Supported...) }
