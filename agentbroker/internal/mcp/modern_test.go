package mcp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
)

// regionSchema mirrors two arguments into headers, as a tool of 2026-07-28 may.
var regionSchema = map[string]any{"type": "object", "properties": map[string]any{
	"region": map[string]any{"type": "string", "x-mcp-header": "Region"},
	"limit":  map[string]any{"type": "integer", "x-mcp-header": "Limit"},
	"sql":    map[string]any{"type": "string"},
}}

func methods(seen []mcptest.Seen) []string {
	var out []string
	for _, s := range seen {
		out = append(out, s.Method)
	}
	return out
}

// TestClientEras (Phase 55): the gateway's client fronts an upstream of
// either era, finds out which once per origin, and speaks each by its rules:
// the modern one without initialize or a session and with the headers that
// mirror the body, the legacy one with initialize, its session and its
// version.
func TestClientEras(t *testing.T) {
	ctx := context.Background()
	hdr := http.Header{"Authorization": {"Bearer up-secret"}}
	cases := []struct {
		name    string
		setup   func(*mcptest.Server)
		version string
	}{
		{"modern only", (*mcptest.Server).OnlyModern, mcp.Modern},
		{"2025-11-25 only", func(s *mcptest.Server) { s.OnlyLegacy("2025-11-25") }, "2025-11-25"},
		{"2025-06-18 only", func(s *mcptest.Server) { s.OnlyLegacy("2025-06-18") }, "2025-06-18"},
		{"lenient legacy", func(*mcptest.Server) {}, mcp.Latest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := mcptest.Start(t, "up-secret", mcptest.Tool{Name: "query", Description: "run sql", Schema: regionSchema})
			tc.setup(up)
			cfg := mcp.ClientConfig{AllowHTTP: true, Eras: mcp.NewEras()}
			for i := 0; i < 2; i++ {
				c, err := mcp.NewClient(cfg, up.URL, hdr)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.Initialize(ctx); err != nil {
					t.Fatalf("client %d: %v", i, err)
				}
				if c.Version() != tc.version {
					t.Fatalf("client %d speaks %s, want %s", i, c.Version(), tc.version)
				}
				tools, err := c.ListTools(ctx)
				if err != nil || len(tools) != 1 {
					t.Fatalf("list: %+v %v", tools, err)
				}
				res, err := c.CallTool(ctx, "query", map[string]any{"region": "eu-west", "limit": float64(5), "sql": "select 1"})
				if err != nil || res.IsError || !strings.HasPrefix(fmt.Sprint(res.Content[0]["text"]), "echo:") {
					t.Fatalf("call: %+v %v", res, err)
				}
				c.Close(ctx)
			}
			seen := up.Seen()
			probes, inits := 0, 0
			for _, s := range seen {
				switch s.Method {
				case "server/discover":
					probes++
				case "initialize":
					inits++
				}
			}
			// Found out once for the origin: one probe, whichever the era.
			if probes != 1 {
				t.Fatalf("%d server/discover probes, want 1: %v", probes, methods(seen))
			}
			want := "modern"
			if tc.version != mcp.Modern {
				want = "legacy"
			}
			if got := cfg.Eras.Era(up.URL); got != want {
				t.Fatalf("remembered %q, want %q", got, want)
			}
			if tc.version != mcp.Modern {
				if inits != 2 {
					t.Fatalf("%d initializes for two legacy clients", inits)
				}
				return
			}
			if inits != 0 {
				t.Fatalf("a modern upstream was sent initialize: %v", methods(seen))
			}
			for _, s := range seen {
				if !s.Modern || s.Header.Get("Mcp-Session-Id") != "" || s.Header.Get(mcp.HeaderProtocolVersion) != mcp.Modern || s.Header.Get(mcp.HeaderMethod) != s.Method {
					t.Fatalf("a modern request out of form: %+v", s)
				}
				if s.Method == "tools/call" && (s.Header.Get(mcp.HeaderName) != "query" || s.Header.Get("Mcp-Param-Region") != "eu-west" || s.Header.Get("Mcp-Param-Limit") != "5") {
					t.Fatalf("tools/call headers: %v", s.Header)
				}
			}
		})
	}
}

// TestClientEraChanges: a remembered era is asked again when the upstream
// answers as the other era does, either way round.
func TestClientEraChanges(t *testing.T) {
	ctx := context.Background()
	hdr := http.Header{"Authorization": {"Bearer up-secret"}}
	up := mcptest.Start(t, "up-secret", mcptest.Tool{Name: "query", Schema: querySchema})
	up.OnlyLegacy("2025-11-25")
	cfg := mcp.ClientConfig{AllowHTTP: true, Eras: mcp.NewEras()}
	open := func() *mcp.Client {
		t.Helper()
		c, _ := mcp.NewClient(cfg, up.URL, hdr)
		if err := c.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := c.CallTool(ctx, "query", map[string]any{"sql": "select 1"}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := open(); c.Modern() || cfg.Eras.Era(up.URL) != "legacy" {
		t.Fatal("not legacy first")
	}
	up.OnlyModern()
	if c := open(); !c.Modern() || cfg.Eras.Era(up.URL) != "modern" {
		t.Fatal("an upstream that moved to the modern revision was not followed")
	}
	up.OnlyLegacy("2025-06-18")
	if c := open(); c.Modern() || c.Version() != "2025-06-18" || cfg.Eras.Era(up.URL) != "legacy" {
		t.Fatal("an upstream that went back was not followed")
	}
}

// TestClientErasPerEndpoint: two servers behind one origin, at two paths,
// are remembered apart.
func TestClientErasPerEndpoint(t *testing.T) {
	ctx := context.Background()
	modernUp := mcptest.Start(t, "up-secret", mcptest.Tool{Name: "query", Schema: querySchema})
	modernUp.OnlyModern()
	legacyUp := mcptest.Start(t, "up-secret", mcptest.Tool{Name: "query", Schema: querySchema})
	legacyUp.OnlyLegacy("2025-11-25")
	mux := http.NewServeMux()
	for path, up := range map[string]*mcptest.Server{"/a/mcp": modernUp, "/b/mcp": legacyUp} {
		target := up.URL
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			req, _ := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
			req.Header = r.Header.Clone()
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vs := range resp.Header {
				w.Header()[k] = vs
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		})
	}
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	cfg := mcp.ClientConfig{AllowHTTP: true, Eras: mcp.NewEras()}
	for round := 0; round < 2; round++ {
		for path, want := range map[string]bool{"/a/mcp": true, "/b/mcp": false} {
			c, _ := mcp.NewClient(cfg, front.URL+path+"?tenant=1", http.Header{"Authorization": {"Bearer up-secret"}})
			if err := c.Initialize(ctx); err != nil || c.Modern() != want {
				t.Fatalf("round %d, %s: modern %v, err %v", round, path, c.Modern(), err)
			}
		}
	}
	if cfg.Eras.Era(front.URL+"/a/mcp") != "modern" || cfg.Eras.Era(front.URL+"/b/mcp") != "legacy" {
		t.Fatal("the two paths are not remembered apart")
	}
	probes := 0
	for _, s := range append(modernUp.Seen(), legacyUp.Seen()...) {
		if s.Method == "server/discover" {
			probes++
		}
	}
	if probes != 2 {
		t.Fatalf("%d probes for two endpoints over two rounds", probes)
	}
}

// fakeUpstream answers every POST with one fixed status and body.
func fakeUpstream(t *testing.T, answer func(method string) (int, string)) string {
	t.Helper()
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mcp.Request
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &req)
		status, body := answer(req.Method)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, strings.ReplaceAll(body, "ID", string(req.ID)))
	}))
	t.Cleanup(h.Close)
	return h.URL
}

// TestClientModernRefusals: a modern error is not a reason to fall back; a
// result that asks for input, or of a kind not known, is an error; a version
// refusal that lists an earlier revision falls back to it.
func TestClientModernRefusals(t *testing.T) {
	ctx := context.Background()
	cfg := mcp.ClientConfig{AllowHTTP: true}
	initOK := `{"jsonrpc":"2.0","id":ID,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`
	cases := []struct {
		name   string
		answer func(string) (int, string)
		want   string // "" = initializes
	}{
		// Each of these would initialize if asked: a client that fell back
		// would succeed, and that is the mistake.
		{"missing capability", func(m string) (int, string) {
			if m == "initialize" {
				return 200, initOK
			}
			return 400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32021,"message":"needs sampling"}}`
		}, "-32021"},
		{"header mismatch", func(m string) (int, string) {
			if m == "initialize" {
				return 200, initOK
			}
			return 400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32020,"message":"Header mismatch"}}`
		}, "-32020"},
		{"version refused, nothing earlier", func(m string) (int, string) {
			if m == "initialize" {
				return 200, initOK
			}
			return 400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2027-01-01"],"requested":"2026-07-28"}}}`
		}, "-32022"},
		{"version refused, an earlier one listed", func(m string) (int, string) {
			if m == "initialize" {
				return 200, initOK
			}
			return 400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2025-06-18"],"requested":"2026-07-28"}}}`
		}, ""},
		{"empty 400", func(m string) (int, string) {
			if m == "initialize" {
				return 200, initOK
			}
			return 400, ``
		}, ""},
		{"405", func(m string) (int, string) {
			if m == "initialize" {
				return 200, initOK
			}
			return 405, `method not allowed`
		}, ""},
		{"500 is no era", func(string) (int, string) { return 500, `oops` }, "HTTP 500"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := mcp.NewClient(cfg, fakeUpstream(t, tc.answer), nil)
			err := c.Initialize(ctx)
			if tc.want == "" {
				if err != nil || c.Modern() {
					t.Fatalf("did not fall back: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
	// A modern upstream that answers a call by asking for input, or with a
	// result of a kind not known: the gateway gives no input, so an error.
	for kind, want := range map[string]string{"input_required": "asked for input", "streaming": "unknown resultType"} {
		url := fakeUpstream(t, func(m string) (int, string) {
			if m == "server/discover" {
				return 200, `{"jsonrpc":"2.0","id":ID,"result":{"resultType":"complete","supportedVersions":["2026-07-28"]}}`
			}
			return 200, `{"jsonrpc":"2.0","id":ID,"result":{"resultType":"` + kind + `","content":[]}}`
		})
		c, _ := mcp.NewClient(cfg, url, nil)
		if err := c.Initialize(ctx); err != nil || !c.Modern() {
			t.Fatalf("modern initialize: %v", err)
		}
		if _, err := c.CallTool(ctx, "x", nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

// TestClientPages: every page of tools is read, and no more than a bound.
func TestClientPages(t *testing.T) {
	ctx := context.Background()
	page := 0
	url := fakeUpstream(t, func(m string) (int, string) {
		switch m {
		case "server/discover":
			return 200, `{"jsonrpc":"2.0","id":ID,"result":{"resultType":"complete","supportedVersions":["2026-07-28"]}}`
		}
		page++
		next := fmt.Sprintf(`,"nextCursor":"p%d"`, page)
		if page == 3 {
			next = ""
		}
		return 200, fmt.Sprintf(`{"jsonrpc":"2.0","id":ID,"result":{"resultType":"complete","tools":[{"name":"t%d","inputSchema":{"type":"object"}}]%s}}`, page, next)
	})
	c, _ := mcp.NewClient(mcp.ClientConfig{AllowHTTP: true}, url, nil)
	if err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	tools, err := c.ListTools(ctx)
	if err != nil || len(tools) != 3 || tools[2].Name != "t3" {
		t.Fatalf("%+v %v", tools, err)
	}
	endless := fakeUpstream(t, func(m string) (int, string) {
		if m == "server/discover" {
			return 200, `{"jsonrpc":"2.0","id":ID,"result":{"resultType":"complete","supportedVersions":["2026-07-28"]}}`
		}
		return 200, `{"jsonrpc":"2.0","id":ID,"result":{"resultType":"complete","tools":[],"nextCursor":"again"}}`
	})
	c, _ = mcp.NewClient(mcp.ClientConfig{AllowHTTP: true}, endless, nil)
	_ = c.Initialize(ctx)
	if _, err := c.ListTools(ctx); err == nil || !strings.Contains(err.Error(), "pages") {
		t.Fatalf("an endless list: %v", err)
	}
}

// TestClientDropsBadAnnotations: a client of the modern revision does not use
// a tool whose x-mcp-header annotations break its rules.
func TestClientDropsBadAnnotations(t *testing.T) {
	ctx := context.Background()
	bad := map[string]map[string]any{
		"on-object":   {"type": "object", "properties": map[string]any{"o": map[string]any{"type": "object", "x-mcp-header": "O"}}},
		"on-number":   {"type": "object", "properties": map[string]any{"n": map[string]any{"type": "number", "x-mcp-header": "N"}}},
		"duplicate":   {"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string", "x-mcp-header": "Same"}, "b": map[string]any{"type": "string", "x-mcp-header": "same"}}},
		"not-a-token": {"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string", "x-mcp-header": "Has Space"}}},
		"in-items":    {"type": "object", "properties": map[string]any{"l": map[string]any{"type": "array", "items": map[string]any{"type": "string", "x-mcp-header": "L"}}}},
		"empty":       {"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string", "x-mcp-header": ""}}},
	}
	tools := []mcptest.Tool{{Name: "good", Schema: regionSchema}}
	for name, schema := range bad {
		tools = append(tools, mcptest.Tool{Name: name, Schema: schema})
	}
	up := mcptest.Start(t, "up-secret", tools...)
	up.OnlyModern()
	c, _ := mcp.NewClient(mcp.ClientConfig{AllowHTTP: true}, up.URL, http.Header{"Authorization": {"Bearer up-secret"}})
	if err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := c.ListTools(ctx)
	if err != nil || len(got) != 1 || got[0].Name != "good" {
		t.Fatalf("kept %+v %v", got, err)
	}
	// The same tools from a legacy upstream are kept: the rule is the
	// modern revision's.
	up.OnlyLegacy("2025-11-25")
	c, _ = mcp.NewClient(mcp.ClientConfig{AllowHTTP: true}, up.URL, http.Header{"Authorization": {"Bearer up-secret"}})
	if err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.ListTools(ctx); len(got) != len(tools) {
		t.Fatalf("a legacy upstream's list was cut to %d", len(got))
	}
}

// TestModernWire: the request checks, the header encoding and the
// Mcp-Param rules, as a server applies them.
func TestModernWire(t *testing.T) {
	body := func(method string, params map[string]any) []byte {
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		return raw
	}
	meta := mcp.RequestMetaFor("cli", "2")
	good := body("tools/call", map[string]any{"name": "q", "arguments": map[string]any{}, "_meta": meta})
	headers := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Add(kv[i], kv[i+1])
		}
		return h
	}
	ok := headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderMethod, "tools/call", mcp.HeaderName, "q")
	req, m, modern := mcp.ParseModern(good)
	if !modern || m.Version != mcp.Modern || m.Client != "cli/2" {
		t.Fatalf("parse: %v %+v", modern, m)
	}
	if e := mcp.CheckModern(ok, req, m); e != nil {
		t.Fatalf("a good request: %v", e)
	}
	for name, h := range map[string]http.Header{
		"no version header":  headers(mcp.HeaderMethod, "tools/call", mcp.HeaderName, "q"),
		"another version":    headers(mcp.HeaderProtocolVersion, "2025-06-18", mcp.HeaderMethod, "tools/call", mcp.HeaderName, "q"),
		"no method header":   headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderName, "q"),
		"another method":     headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderMethod, "tools/list", mcp.HeaderName, "q"),
		"no name header":     headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderMethod, "tools/call"),
		"another name":       headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderMethod, "tools/call", mcp.HeaderName, "r"),
		"two names":          headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderMethod, "tools/call", mcp.HeaderName, "q", mcp.HeaderName, "q"),
		"bad base64 in name": headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderMethod, "tools/call", mcp.HeaderName, "=?base64?***?="),
	} {
		if e := mcp.CheckModern(h, req, m); e == nil || e.Code != mcp.CodeHeaderMismatch {
			t.Fatalf("%s: %v", name, e)
		}
	}
	// The name in its base64 form is the same name.
	if e := mcp.CheckModern(headers(mcp.HeaderProtocolVersion, mcp.Modern, mcp.HeaderMethod, "tools/call", mcp.HeaderName, "=?base64?cQ==?="), req, m); e != nil {
		t.Fatalf("a base64 name: %v", e)
	}
	// _meta without its required capabilities, and another version in _meta.
	noCaps := body("tools/list", map[string]any{"_meta": map[string]any{mcp.MetaProtocolVersion: mcp.Modern}})
	req, m, _ = mcp.ParseModern(noCaps)
	if e := mcp.CheckModern(ok, req, m); e == nil || e.Code != mcp.CodeInvalidParams {
		t.Fatalf("no capabilities: %v", e)
	}
	future := body("tools/list", map[string]any{"_meta": map[string]any{mcp.MetaProtocolVersion: "2027-01-01", mcp.MetaClientCapabilities: map[string]any{}}})
	req, m, _ = mcp.ParseModern(future)
	if e := mcp.CheckModern(ok, req, m); e == nil || e.Code != mcp.CodeUnsupportedVersion || !strings.Contains(fmt.Sprint(e.Data), mcp.Modern) {
		t.Fatalf("a future version: %+v", e)
	}
	// Not modern: no _meta version, a batch, an initialize's params.
	for _, b := range []string{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `[{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}]`, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`} {
		if _, _, modern := mcp.ParseModern([]byte(b)); modern {
			t.Fatalf("taken as modern: %s", b)
		}
	}
	// Encoding: plain ASCII as is; anything else, and the sentinel itself, in base64.
	for in, want := range map[string]string{"eu-west": "eu-west", "Hello, 世界": "=?base64?SGVsbG8sIOS4lueVjA==?=", " pad": "=?base64?IHBhZA==?=", "=?base64?x?=": "=?base64?PT9iYXNlNjQ/eD89?="} {
		if got := mcp.EncodeHeaderValue(in); got != want {
			t.Fatalf("encode %q = %q, want %q", in, got, want)
		}
	}
	// Mcp-Param: present, equal, numbers as numbers; absent with no value;
	// refused when missing, different, or sent for a value the body lacks.
	schema, _ := json.Marshal(regionSchema)
	args := map[string]any{"region": "eu-west", "limit": float64(42)}
	if e := mcp.CheckParamHeaders(headers("Mcp-Param-Region", "eu-west", "Mcp-Param-Limit", "42.0"), schema, args); e != nil {
		t.Fatalf("matching params: %v", e)
	}
	if e := mcp.CheckParamHeaders(http.Header{}, schema, map[string]any{"sql": "x", "region": nil}); e != nil {
		t.Fatalf("no mirrored values: %v", e)
	}
	for name, h := range map[string]http.Header{
		"missing":   headers("Mcp-Param-Limit", "42"),
		"different": headers("Mcp-Param-Region", "us-east", "Mcp-Param-Limit", "42"),
		"number":    headers("Mcp-Param-Region", "eu-west", "Mcp-Param-Limit", "43"),
	} {
		if e := mcp.CheckParamHeaders(h, schema, args); e == nil || e.Code != mcp.CodeHeaderMismatch {
			t.Fatalf("%s: %v", name, e)
		}
	}
	if e := mcp.CheckParamHeaders(headers("Mcp-Param-Region", "eu-west"), schema, map[string]any{}); e == nil {
		t.Fatal("a header for a value the body does not carry was accepted")
	}
	ph, err := mcp.ParamHeaders(schema, map[string]any{"region": "Zürich", "limit": float64(7)})
	if err != nil || ph["Mcp-Param-Region"] != mcp.EncodeHeaderValue("Zürich") || ph["Mcp-Param-Limit"] != "7" {
		t.Fatalf("param headers: %v %v", ph, err)
	}
	// A result in the modern form keeps its fields, says it is complete and
	// who answered.
	r := mcp.ModernResult(map[string]any{"tools": []any{}}, map[string]any{"name": "pamvmcp"})
	if r["resultType"] != mcp.ResultComplete || r["_meta"].(map[string]any)[mcp.MetaServerInfo].(map[string]any)["name"] != "pamvmcp" || r["tools"] == nil {
		t.Fatalf("result: %v", r)
	}
}
