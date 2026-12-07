// Package web embeds the management console: one self-contained page in the
// AS/400 / IBM 5250 green-phosphor idiom, keyboard-first, calling the REST API
// with the human's key. It is served on the administration listener only; the
// agent front door never carries it.
package web

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"net/http"
)

//go:embed static/index.html
var indexHTML []byte

// noncePlaceholder is rewritten per request to the CSP nonce, so the page's one
// inline script and stylesheet run and nothing else can.
var noncePlaceholder = []byte("__CSP_NONCE__")

// Handler serves the console with a strict Content-Security-Policy.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := newNonce()
		if nonce == "" {
			http.Error(w, "console unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; "+
				"connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(bytes.ReplaceAll(indexHTML, noncePlaceholder, []byte(nonce)))
	})
}

// Index returns the raw embedded page (for tests that lint the script).
func Index() []byte { return indexHTML }

// newNonce returns a fresh base64 nonce, or "" if the RNG fails — in which case
// the emitted policy would match no script and the page fails closed.
func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}
