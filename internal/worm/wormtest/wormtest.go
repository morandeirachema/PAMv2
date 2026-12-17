// Package wormtest is an S3 bucket with Object Lock in a test's process
// (PAMv2's Phase 32). It keeps every version of every object, locks a version
// written with a retention date, refuses to remove a locked version before
// its date (a compliance-mode lock whatever the request says), and refuses
// any request that is not signed, by SigV4, with its own key: the signature
// is checked here from the specification, by code that shares nothing with
// the signer the client uses. What it proves is that internal/worm agrees
// with its author's reading of S3; that MinIO agrees too is proven in CI
// (.github/scripts/real-software/evidence-worm.sh).
package wormtest

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- checks the Content-MD5 header a client sends, as S3 does; refused in the FIPS build's enforcing mode
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// Server is the bucket's S3 endpoint.
type Server struct {
	*httptest.Server
	AccessKey, SecretKey, Region string

	mu       sync.Mutex
	now      func() time.Time
	buckets  map[string]*bucket
	seq      int
	requests []string
	// noChecksums makes the server keep no checksum, as a store that does
	// not support them: a client then reads the object to compare.
	noChecksums bool
	// unavailable is how many requests to come are answered 503 SlowDown.
	unavailable int
	// hang makes every request wait until its client gives up.
	hang bool
	// ignoreLocks keeps an object written with a lock without one, as a
	// store that does not do Object Lock but answers 200.
	ignoreLocks bool
}

// Hang makes every request from now on wait until its client gives up.
func (s *Server) Hang() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hang = true
}

// IgnoreLocks makes the server keep what it is given with no lock, and
// answer 200 all the same.
func (s *Server) IgnoreLocks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ignoreLocks = true
}

type bucket struct {
	lock bool
	keys map[string][]*Version // oldest first
}

// Version is one version of an object, or a delete marker.
type Version struct {
	ID           string
	Data         []byte
	Mode         string // COMPLIANCE, GOVERNANCE or ""
	Until        time.Time
	DeleteMarker bool
	Checksum     string // base64 SHA-256, when the write sent one
}

// New starts the server; it stops when the test ends.
func New(t testing.TB) *Server {
	s := &Server{AccessKey: "AKIAWORMTEST0000", SecretKey: "worm-test-secret-key-0123", Region: "us-east-1",
		now: time.Now, buckets: map[string]*bucket{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// SetNow sets the server's clock: a lock's date is judged by it.
func (s *Server) SetNow(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// Unavailable answers the next n requests 503 SlowDown, as a busy store
// does.
func (s *Server) Unavailable(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unavailable = n
}

// KeepNoChecksums makes the server keep no checksum from now on.
func (s *Server) KeepNoChecksums() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noChecksums = true
}

// MakeBucket makes a bucket, with Object Lock or without.
func (s *Server) MakeBucket(name string, objectLock bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buckets[name] = &bucket{lock: objectLock, keys: map[string][]*Version{}}
}

// Versions are the versions of key, oldest first, copied.
func (s *Server) Versions(bucketName, key string) []Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Version
	if b := s.buckets[bucketName]; b != nil {
		for _, v := range b.keys[key] {
			c := *v
			c.Data = append([]byte(nil), v.Data...)
			out = append(out, c)
		}
	}
	return out
}

// Keys are the keys under prefix that hold any version, sorted.
func (s *Server) Keys(bucketName, prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	if b := s.buckets[bucketName]; b != nil {
		for k := range b.keys {
			if strings.HasPrefix(k, prefix) {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Requests are the requests the server was sent, as "METHOD /path?query".
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// Send signs a request with the server's own key and sends it: how a test
// acts as someone holding the bucket's credentials (to try a delete).
func (s *Server) Send(t testing.TB, method, path string, hdr http.Header, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, s.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Content-Sha256", payload)
	creds := aws.Credentials{AccessKeyID: s.AccessKey, SecretAccessKey: s.SecretKey}
	if err := v4.NewSigner().SignHTTP(context.Background(), creds, req, payload, "s3", s.Region, time.Now(),
		func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }); err != nil {
		t.Fatal(err)
	}
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_ = xml.NewEncoder(w).Encode(struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}{Code: code, Message: msg})
}

func writeXML(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(v)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "IncompleteBody", err.Error())
		return
	}
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())
	now := s.now()
	busy := s.unavailable > 0
	if busy {
		s.unavailable--
	}
	hang := s.hang
	s.mu.Unlock()
	if hang {
		<-r.Context().Done()
		return
	}
	if busy {
		writeErr(w, http.StatusServiceUnavailable, "SlowDown", "Please reduce your request rate.")
		return
	}
	// A request's date is judged by the wall clock; a lock's by the server's,
	// which a test moves past a lock's date.
	if status, code, msg := s.verify(r, body, time.Now()); code != "" {
		writeErr(w, status, code, msg)
		return
	}
	bucketName, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[bucketName]
	if b == nil {
		writeErr(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist")
		return
	}
	switch {
	case key == "" && r.Method == http.MethodGet && q.Has("object-lock"):
		if !b.lock {
			writeErr(w, http.StatusNotFound, "ObjectLockConfigurationNotFoundError", "Object Lock configuration does not exist for this bucket")
			return
		}
		writeXML(w, struct {
			XMLName xml.Name `xml:"ObjectLockConfiguration"`
			Enabled string   `xml:"ObjectLockEnabled"`
		}{Enabled: "Enabled"})
	case key == "" && r.Method == http.MethodGet && q.Has("versions"):
		s.list(w, b, q)
	case key != "" && r.Method == http.MethodPut && len(q) == 0:
		s.put(w, r, b, key, body, now)
	case key != "" && r.Method == http.MethodGet && q.Has("retention"):
		v := find(b, key, q.Get("versionId"))
		if v == nil || v.DeleteMarker || v.Mode == "" {
			writeErr(w, http.StatusNotFound, "NoSuchObjectLockConfiguration", "The specified object does not have a ObjectLock configuration")
			return
		}
		writeXML(w, struct {
			XMLName xml.Name `xml:"Retention"`
			Mode    string   `xml:"Mode"`
			Until   string   `xml:"RetainUntilDate"`
		}{Mode: v.Mode, Until: v.Until.UTC().Format(time.RFC3339)})
	case key != "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		v := find(b, key, q.Get("versionId"))
		if v == nil || v.DeleteMarker {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeErr(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		h := w.Header()
		h.Set("Content-Length", strconv.Itoa(len(v.Data)))
		h.Set("X-Amz-Version-Id", v.ID)
		if v.Mode != "" {
			h.Set("X-Amz-Object-Lock-Mode", v.Mode)
			h.Set("X-Amz-Object-Lock-Retain-Until-Date", v.Until.UTC().Format(time.RFC3339))
		}
		if r.Header.Get("X-Amz-Checksum-Mode") == "ENABLED" && v.Checksum != "" {
			h.Set("X-Amz-Checksum-Sha256", v.Checksum)
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write(v.Data)
		}
	case key != "" && r.Method == http.MethodDelete:
		s.remove(w, r, b, key, q.Get("versionId"), now)
	default:
		writeErr(w, http.StatusNotImplemented, "NotImplemented", "wormtest does not do this")
	}
}

// find is the version of key named, or its newest; nil if none.
func find(b *bucket, key, id string) *Version {
	vs := b.keys[key]
	if id == "" {
		if len(vs) == 0 {
			return nil
		}
		return vs[len(vs)-1]
	}
	for _, v := range vs {
		if v.ID == id {
			return v
		}
	}
	return nil
}

func (s *Server) put(w http.ResponseWriter, r *http.Request, b *bucket, key string, body []byte, now time.Time) {
	mode, untilRaw := r.Header.Get("X-Amz-Object-Lock-Mode"), r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")
	var until time.Time
	if mode != "" || untilRaw != "" {
		if !b.lock {
			writeErr(w, http.StatusBadRequest, "InvalidRequest", "Bucket is missing Object Lock Configuration")
			return
		}
		if mode != "COMPLIANCE" && mode != "GOVERNANCE" {
			writeErr(w, http.StatusBadRequest, "InvalidArgument", "Unknown wormMode directive.")
			return
		}
		t, err := time.Parse(time.RFC3339Nano, untilRaw)
		if err != nil || !t.After(now) {
			writeErr(w, http.StatusBadRequest, "InvalidArgument", "The retain until date must be in the future!")
			return
		}
		until = t
		if r.Header.Get("Content-Md5") == "" && r.Header.Get("X-Amz-Checksum-Sha256") == "" {
			writeErr(w, http.StatusBadRequest, "InvalidRequest", "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters")
			return
		}
	}
	if m := r.Header.Get("Content-Md5"); m != "" {
		if fips140.Enforced() {
			writeErr(w, http.StatusBadRequest, "InvalidDigest", "a Content-MD5 header from a process whose FIPS module refuses MD5")
			return
		}
		sum := md5.Sum(body) // #nosec G401 -- S3's integrity header, checked as S3 does
		if m != base64.StdEncoding.EncodeToString(sum[:]) {
			writeErr(w, http.StatusBadRequest, "BadDigest", "The Content-MD5 you specified did not match what we received.")
			return
		}
	}
	checksum := r.Header.Get("X-Amz-Checksum-Sha256")
	if checksum != "" {
		sum := sha256.Sum256(body)
		if checksum != base64.StdEncoding.EncodeToString(sum[:]) {
			writeErr(w, http.StatusBadRequest, "BadDigest", "The SHA256 you specified did not match the calculated checksum.")
			return
		}
	}
	if s.noChecksums {
		checksum = ""
	}
	if s.ignoreLocks {
		mode, until = "", time.Time{}
	}
	if r.Header.Get("If-None-Match") == "*" {
		if v := find(b, key, ""); v != nil && !v.DeleteMarker {
			writeErr(w, http.StatusPreconditionFailed, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
			return
		}
	}
	s.seq++
	v := &Version{ID: fmt.Sprintf("v%06d", s.seq), Data: append([]byte(nil), body...), Mode: mode, Until: until, Checksum: checksum}
	b.keys[key] = append(b.keys[key], v)
	w.Header().Set("X-Amz-Version-Id", v.ID)
	w.WriteHeader(http.StatusOK)
}

// remove is DeleteObject: with no version, a delete marker, which a lock
// does not stop (the version stays, as S3 keeps it); with a version, that
// version gone, unless it is locked.
func (s *Server) remove(w http.ResponseWriter, r *http.Request, b *bucket, key, id string, now time.Time) {
	if id == "" {
		s.seq++
		b.keys[key] = append(b.keys[key], &Version{ID: fmt.Sprintf("v%06d", s.seq), DeleteMarker: true})
		w.Header().Set("X-Amz-Delete-Marker", "true")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	vs := b.keys[key]
	for i, v := range vs {
		if v.ID != id {
			continue
		}
		if v.Mode != "" && v.Until.After(now) {
			bypass := strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true")
			if v.Mode == "COMPLIANCE" || !bypass {
				writeErr(w, http.StatusForbidden, "AccessDenied", "Object is WORM protected and cannot be overwritten")
				return
			}
		}
		b.keys[key] = append(vs[:i:i], vs[i+1:]...)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// list is ListObjectVersions: by key, then the newest version first, after
// the markers, max-keys at a time.
func (s *Server) list(w http.ResponseWriter, b *bucket, q url.Values) {
	prefix, keyMarker, versionMarker := q.Get("prefix"), q.Get("key-marker"), q.Get("version-id-marker")
	max := 1000
	if n, err := strconv.Atoi(q.Get("max-keys")); err == nil && n > 0 && n < max {
		max = n
	}
	var keys []string
	for k := range b.keys {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	type entry struct {
		key string
		v   *Version
	}
	var all []entry
	for _, k := range keys {
		vs := b.keys[k]
		for i := len(vs) - 1; i >= 0; i-- {
			all = append(all, entry{k, vs[i]})
		}
	}
	start := 0
	if keyMarker != "" {
		start = len(all)
		for i, e := range all {
			if e.key < keyMarker {
				continue
			}
			if e.key == keyMarker {
				if versionMarker == "" {
					continue
				}
				if e.v.ID == versionMarker {
					start = i + 1
					break
				}
				continue
			}
			start = i
			break
		}
	}
	type ver struct {
		Key       string `xml:"Key"`
		VersionID string `xml:"VersionId"`
		IsLatest  bool   `xml:"IsLatest"`
		Size      int    `xml:"Size"`
	}
	type marker struct {
		Key       string `xml:"Key"`
		VersionID string `xml:"VersionId"`
		IsLatest  bool   `xml:"IsLatest"`
	}
	out := struct {
		XMLName             xml.Name `xml:"ListVersionsResult"`
		Name                string   `xml:"Name"`
		Prefix              string   `xml:"Prefix"`
		IsTruncated         bool     `xml:"IsTruncated"`
		NextKeyMarker       string   `xml:"NextKeyMarker,omitempty"`
		NextVersionIDMarker string   `xml:"NextVersionIdMarker,omitempty"`
		Versions            []ver    `xml:"Version"`
		DeleteMarkers       []marker `xml:"DeleteMarker"`
	}{Prefix: prefix}
	n := 0
	for i := start; i < len(all); i++ {
		if n == max {
			out.IsTruncated = true
			break
		}
		e := all[i]
		latest := b.keys[e.key][len(b.keys[e.key])-1] == e.v
		if e.v.DeleteMarker {
			out.DeleteMarkers = append(out.DeleteMarkers, marker{Key: e.key, VersionID: e.v.ID, IsLatest: latest})
		} else {
			out.Versions = append(out.Versions, ver{Key: e.key, VersionID: e.v.ID, IsLatest: latest, Size: len(e.v.Data)})
		}
		out.NextKeyMarker, out.NextVersionIDMarker = e.key, e.v.ID
		n++
	}
	if !out.IsTruncated {
		out.NextKeyMarker, out.NextVersionIDMarker = "", ""
	}
	writeXML(w, out)
}

// verify checks a request's SigV4 signature, from the specification: the
// canonical request, the string to sign, the key derived from the secret,
// the date, the scope, and the payload's hash against the body. It returns
// the S3 error to answer, or code "" for a request signed with this server's
// key.
func (s *Server) verify(r *http.Request, body []byte, now time.Time) (int, string, string) {
	authz := r.Header.Get("Authorization")
	const algo = "AWS4-HMAC-SHA256"
	if !strings.HasPrefix(authz, algo+" ") {
		return http.StatusForbidden, "AccessDenied", "the request is not signed"
	}
	fields := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(authz, algo+" "), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}
	scope := strings.Split(fields["Credential"], "/")
	if len(scope) != 5 || scope[0] != s.AccessKey {
		return http.StatusForbidden, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records."
	}
	if scope[2] != s.Region || scope[3] != "s3" || scope[4] != "aws4_request" {
		return http.StatusBadRequest, "AuthorizationHeaderMalformed", "the credential's scope is not this server's"
	}
	amzDate := r.Header.Get("X-Amz-Date")
	at, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil || amzDate[:8] != scope[1] {
		return http.StatusForbidden, "AccessDenied", "no X-Amz-Date, or not the credential's date"
	}
	if d := now.Sub(at); d > 15*time.Minute || d < -15*time.Minute {
		return http.StatusForbidden, "RequestTimeTooSkewed", "The difference between the request time and the current time is too large."
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	sum := sha256.Sum256(body)
	if payload != hex.EncodeToString(sum[:]) {
		return http.StatusBadRequest, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed."
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	has := map[string]bool{}
	for _, h := range signed {
		has[h] = true
	}
	for _, need := range []string{"host", "x-amz-date", "x-amz-content-sha256"} {
		if !has[need] {
			return http.StatusForbidden, "AccessDenied", need + " is not signed"
		}
	}
	for name := range r.Header {
		if l := strings.ToLower(name); strings.HasPrefix(l, "x-amz-") && !has[l] {
			return http.StatusForbidden, "AccessDenied", "There were headers present in the request which were not signed: " + l
		}
	}
	var canon strings.Builder
	canon.WriteString(r.Method + "\n")
	canon.WriteString(uriEncode(r.URL.Path, true) + "\n")
	canon.WriteString(canonicalQuery(r.URL.RawQuery) + "\n")
	for _, h := range signed {
		var v string
		switch h {
		case "host":
			v = r.Host
		case "content-length":
			v = strconv.FormatInt(r.ContentLength, 10)
		default:
			var vals []string
			for _, x := range r.Header.Values(h) {
				vals = append(vals, strings.Join(strings.Fields(x), " "))
			}
			v = strings.Join(vals, ",")
		}
		canon.WriteString(h + ":" + v + "\n")
	}
	canon.WriteString("\n" + strings.Join(signed, ";") + "\n" + payload)
	creq := sha256.Sum256([]byte(canon.String()))
	toSign := algo + "\n" + amzDate + "\n" + strings.Join(scope[1:], "/") + "\n" + hex.EncodeToString(creq[:])
	mac := func(key []byte, data string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(data))
		return m.Sum(nil)
	}
	key := mac(mac(mac(mac([]byte("AWS4"+s.SecretKey), scope[1]), scope[2]), "s3"), "aws4_request")
	want := hex.EncodeToString(mac(key, toSign))
	if !hmac.Equal([]byte(want), []byte(fields["Signature"])) {
		return http.StatusForbidden, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided."
	}
	return 0, "", ""
}

// uriEncode is S3's encoding of a path or a query component: the unreserved
// characters as they are, '/' as it is in a path, every other byte %XX.
func uriEncode(s string, path bool) string {
	var out strings.Builder
	for _, c := range []byte(s) {
		if ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || strings.IndexByte("-_.~", c) >= 0 || (path && c == '/') {
			out.WriteByte(c)
			continue
		}
		fmt.Fprintf(&out, "%%%02X", c)
	}
	return out.String()
}

// canonicalQuery sorts the query's pairs by name, then value, each encoded.
func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	type pair struct{ k, v string }
	var pairs []pair
	for _, p := range strings.Split(raw, "&") {
		k, v, _ := strings.Cut(p, "=")
		k, _ = url.QueryUnescape(k)
		v, _ = url.QueryUnescape(v)
		pairs = append(pairs, pair{uriEncode(k, false), uriEncode(v, false)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.k + "=" + p.v
	}
	return strings.Join(out, "&")
}
