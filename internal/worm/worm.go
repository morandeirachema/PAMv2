// Package worm keeps the server's evidence on write-once storage (PAMv2's
// Phase 32): an S3 bucket with Object Lock, each object written once with a
// retention date in compliance mode, so that nobody, an administrator of the
// bucket included, removes it before that date. A directory is as safe as
// whoever can delete in it; a locked object is safe from everyone until its
// date, the bucket's own administrators and this server's credentials
// included.
//
// Three kinds of evidence go there, each the operator's choice
// (PAM_EVIDENCE_S3_STORE): the trail's checkpoints (Phase 25), the archive
// retention writes before it cuts the trail (Phase 17), and session
// recordings, as they are on disk: sealed when PAM_RECORDING_ENCRYPT is on.
//
// It speaks the few S3 calls it needs itself, signed with the AWS SDK's SigV4
// signer and addressed by path (https://endpoint/bucket/key), so MinIO and
// other S3-compatible stores are spoken to as AWS is: GetObjectLockConfiguration
// at start, HeadObject, PutObject with the lock and a checksum, GetObject, and
// ListObjectVersions, which a delete marker cannot hide a checkpoint from. It
// has no call that removes anything, by design (TestTheBucketCannotRemove).
package worm

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- Content-MD5 is S3's integrity header for an Object Lock write, not a security primitive; never used in the FIPS build's enforcing mode
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awscfg "github.com/aws/aws-sdk-go-v2/config"

	"github.com/morandeirachema/pamv2/internal/fips"
)

// Kind is a kind of evidence the bucket keeps, and the folder of its keys.
type Kind string

// The kinds of evidence (PAM_EVIDENCE_S3_STORE).
const (
	Checkpoints Kind = "checkpoints" // the trail's signed heads (Phase 25)
	Archive     Kind = "archive"     // what retention writes before it cuts (Phase 17)
	Recordings  Kind = "recordings"  // session recordings, as they are on disk
)

// AllKinds are the kinds, in the order the settings name them.
var AllKinds = []Kind{Checkpoints, Archive, Recordings}

// ParseKinds reads PAM_EVIDENCE_S3_STORE: a comma-separated list of kinds,
// each at most once. Empty is every kind.
func ParseKinds(s string) ([]Kind, error) {
	if strings.TrimSpace(s) == "" {
		return append([]Kind(nil), AllKinds...), nil
	}
	seen := map[Kind]bool{}
	var out []Kind
	for _, part := range strings.Split(s, ",") {
		k := Kind(strings.ToLower(strings.TrimSpace(part)))
		if k == "" {
			continue
		}
		known := false
		for _, a := range AllKinds {
			known = known || a == k
		}
		if !known {
			return nil, fmt.Errorf("%q is not a kind of evidence (checkpoints, archive, recordings)", part)
		}
		if seen[k] {
			return nil, fmt.Errorf("%q is named twice", k)
		}
		seen[k] = true
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, errors.New("names no kind of evidence")
	}
	return out, nil
}

// Config is where the bucket is and how this server signs in to it.
type Config struct {
	// Endpoint is the S3 service: https://s3.<region>.amazonaws.com when
	// empty, or a MinIO or other S3-compatible store's address.
	Endpoint string
	Bucket   string
	// Region signs the requests; us-east-1 when empty.
	Region string
	// Prefix is put before every key ("pam/prod/"), so one bucket can hold
	// more than one deployment's evidence.
	Prefix string
	// AccessKey and SecretKey sign the requests; both empty is the AWS SDK's
	// default chain (the environment, a web identity, an instance's role).
	AccessKey string
	SecretKey string
	// RetainDays is how long each object is locked from its write; 0 opens
	// the bucket to read only (pam-server -verify-checkpoints, -verify-export).
	RetainDays int
	// Keep is the kinds of evidence this server writes there.
	Keep []Kind
	// HTTPClient and Now are for tests.
	HTTPClient *http.Client
	Now        func() time.Time
}

// Bucket is a bucket with Object Lock this server writes its evidence to.
type Bucket struct {
	endpoint *url.URL
	bucket   string
	region   string
	prefix   string
	retain   time.Duration
	keep     map[Kind]bool
	creds    aws.CredentialsProvider
	signer   *v4.Signer
	client   *http.Client
	now      func() time.Time
}

// bucketRE is an S3 bucket's name (the general-purpose rules).
var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// regionRE is a region's name.
var regionRE = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// prefixRE is a key prefix: S3's safe characters, no leading slash.
var prefixRE = regexp.MustCompile(`^[A-Za-z0-9!_.*'()/-]*$`)

// MaxRetainDays is the longest a lock is set for: a hundred years.
const MaxRetainDays = 36500

// ValidateConfig checks a Config as Open does, without opening anything:
// what pam-server's settings are checked with before it starts.
func ValidateConfig(c Config) error {
	_, _, _, err := normalized(c)
	return err
}

// normalized checks c and returns its endpoint, region and prefix.
func normalized(c Config) (*url.URL, string, string, error) {
	if !bucketRE.MatchString(c.Bucket) || strings.Contains(c.Bucket, "..") {
		return nil, "", "", fmt.Errorf("bucket %q is not an S3 bucket's name", c.Bucket)
	}
	region := c.Region
	if region == "" {
		region = "us-east-1"
	}
	if !regionRE.MatchString(region) {
		return nil, "", "", fmt.Errorf("region %q is not a region's name", region)
	}
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = "https://s3." + region + ".amazonaws.com"
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", "", fmt.Errorf("endpoint %q is not an http or https address with nothing after its host", endpoint)
	}
	u.Path = ""
	prefix := c.Prefix
	if !prefixRE.MatchString(prefix) || strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "//") || strings.Contains(prefix, "..") {
		return nil, "", "", fmt.Errorf("prefix %q: letters, digits and !_.*'()/- only, not starting with a slash", prefix)
	}
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if (c.AccessKey == "") != (c.SecretKey == "") {
		return nil, "", "", errors.New("the access key and the secret key are set together, or neither is (the AWS default chain)")
	}
	if c.RetainDays < 0 || c.RetainDays > MaxRetainDays {
		return nil, "", "", fmt.Errorf("retention of %d days: between 1 and %d", c.RetainDays, MaxRetainDays)
	}
	return u, region, prefix, nil
}

// Open makes the bucket's client. It calls nothing: Check asks the bucket.
func Open(ctx context.Context, c Config) (*Bucket, error) {
	u, region, prefix, err := normalized(c)
	if err != nil {
		return nil, fmt.Errorf("worm: %w", err)
	}
	b := &Bucket{endpoint: u, bucket: c.Bucket, region: region, prefix: prefix,
		retain: time.Duration(c.RetainDays) * 24 * time.Hour, keep: map[Kind]bool{},
		signer: v4.NewSigner(), client: c.HTTPClient, now: c.Now}
	for _, k := range c.Keep {
		b.keep[k] = true
	}
	if c.AccessKey != "" {
		access, secret := c.AccessKey, c.SecretKey
		b.creds = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret, Source: "PAM_EVIDENCE_S3_ACCESS_KEY"}, nil
		})
	} else {
		cfg, err := awscfg.LoadDefaultConfig(ctx, awscfg.WithRegion(region))
		if err != nil {
			return nil, fmt.Errorf("worm: the AWS default credential chain: %w", err)
		}
		if cfg.Credentials == nil {
			return nil, errors.New("worm: no credentials: set PAM_EVIDENCE_S3_ACCESS_KEY and PAM_EVIDENCE_S3_SECRET_KEY, or give the AWS default chain some")
		}
		b.creds = cfg.Credentials
	}
	if b.client == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		// A redirect is never followed: a signed request goes to the endpoint
		// the operator named and nowhere else (S3 answers a wrong region with
		// one, which is an error to fix in the settings).
		b.client = &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if b.now == nil {
		b.now = time.Now
	}
	return b, nil
}

// String names the bucket and its prefix, with no credential in it.
func (b *Bucket) String() string {
	if b == nil {
		return ""
	}
	return "s3://" + b.bucket + "/" + b.prefix
}

// Endpoint is the address of the S3 service.
func (b *Bucket) Endpoint() string { return b.endpoint.String() }

// RetainDays is how long each object is locked from its write.
func (b *Bucket) RetainDays() int { return int(b.retain / (24 * time.Hour)) }

// Keeps reports whether this server writes kind k to the bucket; a nil
// Bucket keeps nothing.
func (b *Bucket) Keeps(k Kind) bool { return b != nil && b.keep[k] }

// KeyOf is the key of an object of kind k named name: the prefix, the kind's
// folder, the name.
func (b *Bucket) KeyOf(k Kind, name string) string { return b.prefix + string(k) + "/" + name }

// Error is an answer of the bucket that is not the one asked for.
type Error struct {
	Op      string
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("worm: %s: the bucket answered %d", e.Op, e.Status)
	}
	return fmt.Sprintf("worm: %s: the bucket answered %d %s: %s", e.Op, e.Status, e.Code, e.Message)
}

var (
	// ErrNotLocked is a bucket without Object Lock: its objects could be
	// removed, and the server does not start against it.
	ErrNotLocked = errors.New("worm: the bucket has no Object Lock")
	// ErrNotFound is an object the bucket does not hold.
	ErrNotFound = errors.New("worm: no such object")
	// ErrTaken is a name the bucket already holds with other bytes: a
	// write-once name is never written over.
	ErrTaken = errors.New("worm: the bucket already holds other bytes under this name")
	// ErrNotOnRecord is a file whose bytes are not the ones its row in the
	// trail names: it is not sent.
	ErrNotOnRecord = errors.New("worm: the file is not the one on record")
	// errReadOnly is a write to a bucket opened with no retention.
	errReadOnly = errors.New("worm: the bucket was opened to read, with no retention to write with")
)

// answer reads the bucket's error from a response and closes its body.
func answer(op string, resp *http.Response) error {
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	var body struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	_ = xml.Unmarshal(raw, &body)
	return &Error{Op: op, Status: resp.StatusCode, Code: body.Code, Message: body.Message}
}

// emptySHA256 is the SHA-256 of no bytes, the payload hash of a request with
// no body.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// escape encodes s as S3 reads a path or a query: every byte but the
// unreserved characters (and '/' in a key) as %XX.
func escape(s string, keepSlash bool) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			out.WriteByte(c)
		case c == '/' && keepSlash:
			out.WriteByte(c)
		default:
			fmt.Fprintf(&out, "%%%02X", c)
		}
	}
	return out.String()
}

// do sends one signed request for key ("" for the bucket itself) and returns
// the response. payload is the hex SHA-256 of body, which S3 checks.
func (b *Bucket) do(ctx context.Context, method, key string, query url.Values, hdr http.Header, body io.ReadSeeker, size int64, payload string) (*http.Response, error) {
	u := *b.endpoint
	u.Path, u.RawPath = "/"+b.bucket, "/"+escape(b.bucket, false)
	if key != "" {
		u.Path += "/" + key
		u.RawPath += "/" + escape(key, true)
	}
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil) // #nosec G704 -- the operator's PAM_EVIDENCE_S3_ENDPOINT and bucket
	if err != nil {
		return nil, err
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	if body != nil {
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		req.Body, req.ContentLength = io.NopCloser(body), size
		req.GetBody = func() (io.ReadCloser, error) {
			if _, err := body.Seek(0, io.SeekStart); err != nil {
				return nil, err
			}
			return io.NopCloser(body), nil
		}
		if size == 0 {
			req.Body = http.NoBody
		}
	}
	req.Header.Set("X-Amz-Content-Sha256", payload)
	creds, err := b.creds.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("worm: credentials: %w", err)
	}
	// S3 reads the path as it is sent, encoded once: escape did it, and the
	// signer must not encode it a second time.
	if err := b.signer.SignHTTP(ctx, creds, req, payload, "s3", b.region, b.now(),
		func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true }); err != nil {
		return nil, fmt.Errorf("worm: signing: %w", err)
	}
	return b.client.Do(req) // #nosec G704 -- the operator's PAM_EVIDENCE_S3_ENDPOINT
}

// Check asks the bucket whether Object Lock is on (GetObjectLockConfiguration):
// the server does not start against a bucket that says it is not, or that
// does not answer, because evidence written there could be removed.
func (b *Bucket) Check(ctx context.Context) error {
	resp, err := b.do(ctx, http.MethodGet, "", url.Values{"object-lock": {""}}, nil, nil, 0, emptySHA256)
	if err != nil {
		return fmt.Errorf("worm: %s: %w", b, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		e := answer("object lock configuration", resp)
		if ae := (*Error)(nil); errors.As(e, &ae) && ae.Code == "ObjectLockConfigurationNotFoundError" {
			return fmt.Errorf("%w (%s): make the bucket with Object Lock on", ErrNotLocked, b)
		}
		return e
	}
	if resp.StatusCode != http.StatusOK {
		return answer("object lock configuration", resp)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	var cfg struct {
		Enabled string `xml:"ObjectLockEnabled"`
	}
	if err := xml.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("worm: the object lock configuration of %s does not parse: %w", b, err)
	}
	if cfg.Enabled != "Enabled" {
		return fmt.Errorf("%w (%s): make the bucket with Object Lock on", ErrNotLocked, b)
	}
	return nil
}

// RetainUntil is the date a write now is locked until.
func (b *Bucket) RetainUntil() time.Time {
	return b.now().UTC().Add(b.retain).Truncate(time.Second)
}

// Put writes data under key, once, locked in compliance mode until
// RetainUntil. A name the bucket already holds with the same bytes is
// written (an earlier pass wrote it); with other bytes it is ErrTaken.
func (b *Bucket) Put(ctx context.Context, key string, data []byte) error {
	sum := sha256.Sum256(data)
	var md []byte
	if !fips.Enforced() {
		m := md5.Sum(data) // #nosec G401 -- S3's Content-MD5 integrity header, not a security primitive
		md = m[:]
	}
	return b.put(ctx, key, bytes.NewReader(data), int64(len(data)), sum[:], md)
}

// PutFile writes the file at path under key, as Put does. want, when not
// empty, is the hex SHA-256 its row in the trail names: a file that is no
// longer those bytes is not sent (ErrNotOnRecord), and the bucket itself
// refuses one that changes while it is sent, by the checksum.
func (b *Bucket) PutFile(ctx context.Context, key, path, want string) error {
	f, err := os.Open(path) // #nosec G304 -- a recording the server wrote, in its own recording directory
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("worm: %s is not a regular file", path)
	}
	h := sha256.New()
	var m hash.Hash
	w := io.Writer(h)
	if !fips.Enforced() {
		m = md5.New() // #nosec G401 -- S3's Content-MD5 integrity header, not a security primitive
		w = io.MultiWriter(h, m)
	}
	n, err := io.Copy(w, f)
	if err != nil {
		return err
	}
	sum := h.Sum(nil)
	if want != "" && !strings.EqualFold(hex.EncodeToString(sum), want) {
		return fmt.Errorf("%w: %s has SHA-256 %s, and its record says %s", ErrNotOnRecord, path, hex.EncodeToString(sum), want)
	}
	var md []byte
	if m != nil {
		md = m.Sum(nil)
	}
	return b.put(ctx, key, f, n, sum, md)
}

// put is Put and PutFile: a name already held is looked at first, then the
// write is made with If-None-Match, so that two replicas, or a pass that
// stopped half way, never write one name twice.
func (b *Bucket) put(ctx context.Context, key string, body io.ReadSeeker, size int64, sum, md []byte) error {
	if b.retain <= 0 {
		return errReadOnly
	}
	if held, err := b.holds(ctx, key, sum); err != nil || held {
		return err
	}
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("If-None-Match", "*")
	hdr.Set("X-Amz-Object-Lock-Mode", "COMPLIANCE")
	hdr.Set("X-Amz-Object-Lock-Retain-Until-Date", b.RetainUntil().Format("2006-01-02T15:04:05.000Z"))
	hdr.Set("X-Amz-Sdk-Checksum-Algorithm", "SHA256")
	hdr.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(sum))
	if md != nil {
		hdr.Set("Content-Md5", base64.StdEncoding.EncodeToString(md))
	}
	resp, err := b.do(ctx, http.MethodPut, key, nil, hdr, body, size, hex.EncodeToString(sum))
	if err != nil {
		return fmt.Errorf("worm: put %s: %w", key, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		resp.Body.Close()
		return nil
	case http.StatusPreconditionFailed, http.StatusConflict:
		// Written between the look and the write: by another replica, with
		// the same bytes, or it is taken.
		resp.Body.Close()
		held, err := b.holds(ctx, key, sum)
		if err != nil {
			return err
		}
		if !held {
			return fmt.Errorf("%w: %s", ErrTaken, key)
		}
		return nil
	}
	return answer("put "+key, resp)
}

// holds reports whether the bucket's newest version of key holds the bytes
// whose SHA-256 is sum: false when there is none, ErrTaken when it holds
// others. The checksum the write stored answers; a store that keeps none is
// read and hashed.
func (b *Bucket) holds(ctx context.Context, key string, sum []byte) (bool, error) {
	hdr := http.Header{}
	hdr.Set("X-Amz-Checksum-Mode", "ENABLED")
	resp, err := b.do(ctx, http.MethodHead, key, nil, hdr, nil, 0, emptySHA256)
	if err != nil {
		return false, fmt.Errorf("worm: head %s: %w", key, err)
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
	default:
		return false, &Error{Op: "head " + key, Status: resp.StatusCode}
	}
	if cs := resp.Header.Get("X-Amz-Checksum-Sha256"); cs != "" {
		if cs == base64.StdEncoding.EncodeToString(sum) {
			return true, nil
		}
		return false, fmt.Errorf("%w: %s", ErrTaken, key)
	}
	got, err := b.digest(ctx, key)
	if err != nil {
		return false, err
	}
	if bytes.Equal(got, sum) {
		return true, nil
	}
	return false, fmt.Errorf("%w: %s", ErrTaken, key)
}

// digest is the SHA-256 of the newest version of key, read whole.
func (b *Bucket) digest(ctx context.Context, key string) ([]byte, error) {
	resp, err := b.do(ctx, http.MethodGet, key, nil, nil, nil, 0, emptySHA256)
	if err != nil {
		return nil, fmt.Errorf("worm: get %s: %w", key, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, answer("get "+key, resp)
	}
	defer resp.Body.Close()
	h := sha256.New()
	if _, err := io.Copy(h, resp.Body); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// Read reads the object key, the version named or the newest, at most max
// bytes: one more is an error.
func (b *Bucket) Read(ctx context.Context, key, version string, max int64) ([]byte, error) {
	raw, err := b.ReadAtMost(ctx, key, version, max+1)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("worm: %s is more than %d bytes", key, max)
	}
	return raw, nil
}

// ReadAtMost reads the first n bytes of the object key at most, the version
// named or the newest: what a reader that refuses anything larger reads, so
// that an object too large to be what it is named is refused by its reader
// and not read whole.
func (b *Bucket) ReadAtMost(ctx context.Context, key, version string, n int64) ([]byte, error) {
	q := url.Values{}
	if version != "" {
		q.Set("versionId", version)
	}
	resp, err := b.do(ctx, http.MethodGet, key, q, nil, nil, 0, emptySHA256)
	if err != nil {
		return nil, fmt.Errorf("worm: get %s: %w", key, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, answer("get "+key, resp)
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, n))
}

// Object is one version of an object the bucket holds.
type Object struct {
	Key       string
	VersionID string
	Size      int64
	Latest    bool
}

// maxListPages bounds a listing: a million versions at a thousand a page.
const maxListPages = 1000

// List lists every version of every object whose key starts with keyPrefix
// (ListObjectVersions): a version a delete marker stands in front of is
// listed too, so a marker someone placed hides nothing from this server.
// Delete markers themselves are not objects, and are left out.
func (b *Bucket) List(ctx context.Context, keyPrefix string) ([]Object, error) {
	var out []Object
	keyMarker, versionMarker := "", ""
	for page := 0; page < maxListPages; page++ {
		q := url.Values{"versions": {""}, "prefix": {keyPrefix}, "max-keys": {"1000"}}
		if keyMarker != "" {
			q.Set("key-marker", keyMarker)
			if versionMarker != "" {
				q.Set("version-id-marker", versionMarker)
			}
		}
		resp, err := b.do(ctx, http.MethodGet, "", q, nil, nil, 0, emptySHA256)
		if err != nil {
			return nil, fmt.Errorf("worm: list %s: %w", keyPrefix, err)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, answer("list "+keyPrefix, resp)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		var res struct {
			IsTruncated         bool   `xml:"IsTruncated"`
			NextKeyMarker       string `xml:"NextKeyMarker"`
			NextVersionIDMarker string `xml:"NextVersionIdMarker"`
			Versions            []struct {
				Key       string `xml:"Key"`
				VersionID string `xml:"VersionId"`
				IsLatest  bool   `xml:"IsLatest"`
				Size      int64  `xml:"Size"`
			} `xml:"Version"`
		}
		if err := xml.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("worm: the listing of %s does not parse: %w", keyPrefix, err)
		}
		for _, v := range res.Versions {
			if strings.HasPrefix(v.Key, keyPrefix) {
				out = append(out, Object{Key: v.Key, VersionID: v.VersionID, Size: v.Size, Latest: v.IsLatest})
			}
		}
		if !res.IsTruncated {
			return out, nil
		}
		if res.NextKeyMarker == "" || (res.NextKeyMarker == keyMarker && res.NextVersionIDMarker == versionMarker) {
			return nil, fmt.Errorf("worm: the listing of %s does not move on", keyPrefix)
		}
		keyMarker, versionMarker = res.NextKeyMarker, res.NextVersionIDMarker
	}
	return nil, fmt.Errorf("worm: the listing of %s is longer than %d pages", keyPrefix, maxListPages)
}
