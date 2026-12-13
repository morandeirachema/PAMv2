package api_test

import (
	"context"
	"crypto/fips140"
	"net/http"

	"github.com/coder/websocket"
)

// wsDial is websocket.Dial with the handshake's SHA-1 outside the FIPS
// build's enforcement, as the server's accept is (PAMv2's Phase 22).
func wsDial(ctx context.Context, u string, opts *websocket.DialOptions) (c *websocket.Conn, resp *http.Response, err error) {
	fips140.WithoutEnforcement(func() { c, resp, err = websocket.Dial(ctx, u, opts) })
	return c, resp, err
}
