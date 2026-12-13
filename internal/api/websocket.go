package api

import (
	"crypto/fips140"
	"net/http"

	"github.com/coder/websocket"
)

// acceptWebSocket is websocket.Accept with the handshake's SHA-1 outside the
// FIPS build's enforcement (PAMv2's Phase 22). RFC 6455 hashes the client's
// key with SHA-1 to prove the server read the request: framing, not
// security, which is what fips140.WithoutEnforcement is for. Everything the
// socket then carries is the session's, under the approved TLS of the
// listener. Outside the FIPS build it is websocket.Accept.
func acceptWebSocket(w http.ResponseWriter, r *http.Request, opts *websocket.AcceptOptions) (ws *websocket.Conn, err error) {
	fips140.WithoutEnforcement(func() { ws, err = websocket.Accept(w, r, opts) })
	return ws, err
}
