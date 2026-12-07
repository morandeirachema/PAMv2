package auditfwd

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// HTTPConfig configures the HTTPS sink.
type HTTPConfig struct {
	// URL is the collector's endpoint: https, or http only when AllowHTTP
	// (config allows it for a loopback host only). No user information.
	URL string
	// TokenFile, when set, holds the bearer sent with each batch. It is read
	// for every batch, so a rotated token is used from the next one; it is
	// never logged and never part of an error.
	TokenFile string
	// Secret, when set, signs each body (X-PAMvMCP-Signature: sha256=<hex>),
	// as the alert webhook does.
	Secret    string
	CA        *x509.CertPool
	Timeout   time.Duration
	AllowHTTP bool
}

// HTTPSink POSTs each batch as NDJSON: one OCSF object per line.
type HTTPSink struct {
	url       string
	target    string
	tokenFile string
	secret    []byte
	client    *http.Client
}

// Batch headers name the rows a body carries, so a receiver can log or
// de-duplicate a whole batch without parsing it.
const (
	HeaderBatch   = "X-PAMvMCP-Batch"   // "<first id>-<last id>"
	HeaderRecords = "X-PAMvMCP-Records" // count of lines
)

// maxTokenBytes bounds the token file read.
const maxTokenBytes = 16 << 10

// NewHTTP builds the HTTPS sink.
func NewHTTP(c HTTPConfig) (*HTTPSink, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && c.AllowHTTP)) {
		return nil, errors.New("siem: the collector URL must be an absolute https URL with no user information or fragment")
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	tr := &http.Transport{
		// Never an environment proxy: the token goes where the operator wrote.
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.CA},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        2,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	h := &HTTPSink{
		url:       c.URL,
		target:    u.Scheme + "://" + u.Host + u.EscapedPath(),
		tokenFile: c.TokenFile,
		secret:    []byte(c.Secret),
		client: &http.Client{
			Transport: tr,
			Timeout:   c.Timeout,
			// A redirect could move the batch and its bearer elsewhere: a
			// 3xx is an answer that refuses the batch, never followed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if c.TokenFile != "" {
		if _, err := h.token(); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// Kind implements Sink.
func (h *HTTPSink) Kind() string { return "https" }

// Target implements Sink: scheme, host and path, never the query.
func (h *HTTPSink) Target() string { return h.target }

// Close implements Sink.
func (h *HTTPSink) Close() error {
	h.client.CloseIdleConnections()
	return nil
}

// Send implements Sink: one POST, 2xx = taken.
func (h *HTTPSink) Send(ctx context.Context, recs []Record) error {
	if len(recs) == 0 {
		return nil
	}
	var body bytes.Buffer
	for _, r := range recs {
		b, err := json.Marshal(r.OCSF)
		if err != nil {
			return fmt.Errorf("siem: rendering row %d: %w", r.Event.ID, err)
		}
		body.Write(b)
		body.WriteByte('\n')
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body.Bytes()))
	if err != nil {
		return errors.New("siem: building the request failed")
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set(HeaderBatch, strconv.FormatInt(recs[0].Event.ID, 10)+"-"+strconv.FormatInt(recs[len(recs)-1].Event.ID, 10))
	req.Header.Set(HeaderRecords, strconv.Itoa(len(recs)))
	if len(h.secret) > 0 {
		req.Header.Set(SignatureHeader, Sign(h.secret, body.Bytes()))
	}
	if h.tokenFile != "" {
		tok, err := h.token()
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		// The *url.Error names the URL; the inner error is enough and the
		// token is in a header, never in either.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("siem: request to %s failed: %v", h.target, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("siem: %s answered %d", h.target, resp.StatusCode)
	}
	return nil
}

// token reads the bearer for one batch. The error never carries the content.
func (h *HTTPSink) token() (string, error) {
	f, err := os.Open(h.tokenFile)
	if err != nil {
		return "", errors.New("siem: the token file cannot be read")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	if err != nil || len(b) > maxTokenBytes {
		return "", errors.New("siem: the token file cannot be read, or is over 16 KiB")
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" || strings.ContainsFunc(tok, func(r rune) bool { return r < 0x21 || r == 0x7f }) {
		return "", errors.New("siem: the token file must hold one token, no spaces or control characters")
	}
	return tok, nil
}

// SignatureHeader carries `sha256=<hex HMAC-SHA256(secret, body)>`, the
// agent broker's webhook signature, on a batch to a collector that holds the
// shared secret.
const SignatureHeader = "X-PAMvMCP-Signature"

// Sign is the value of SignatureHeader for body.
func Sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}
