package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// The modern revision's wire (MCP 2026-07-28, Phase 55): what a request says
// about itself in params._meta, the headers that mirror its body, the errors a
// server answers with, and what every result carries.

// The request and result metadata keys.
const (
	MetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	MetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	MetaClientInfo         = "io.modelcontextprotocol/clientInfo"
	MetaServerInfo         = "io.modelcontextprotocol/serverInfo"
)

// The error codes the revision defines in the range it reserves (-32020 to
// -32099), each answered with HTTP 400.
const (
	CodeHeaderMismatch     = -32020
	CodeMissingCapability  = -32021
	CodeUnsupportedVersion = -32022
)

// IsModernCode reports whether code is in the range the modern revision
// reserves: an error only a modern server sends. A client that meets one
// knows the server is modern and does not fall back to initialize.
func IsModernCode(code int) bool { return code <= -32020 && code >= -32099 }

// The headers that mirror a request's body.
const (
	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"
	HeaderParamPrefix     = "Mcp-Param-"
)

// ResultComplete is the resultType of a result that is final.
const ResultComplete = "complete"

// RequestMeta is what a modern request says about itself.
type RequestMeta struct {
	// Version is _meta's protocolVersion; Capabilities its clientCapabilities
	// (required, an empty object meaning none); Client the declared client,
	// "name/version", bounded, as provenance and never for a decision.
	Version      string
	Capabilities json.RawMessage
	Client       string
}

// ParseModern reads one request body. modern is true when the body is one
// JSON object whose params._meta names a protocol version: the request is in
// the modern form, whatever else is wrong with it.
func ParseModern(body []byte) (req Request, meta RequestMeta, modern bool) {
	if t := trimLeft(body); len(t) == 0 || t[0] != '{' {
		return req, meta, false
	}
	if json.Unmarshal(body, &req) != nil {
		return req, meta, false
	}
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if len(req.Params) == 0 || json.Unmarshal(req.Params, &p) != nil || p.Meta == nil {
		return req, meta, false
	}
	raw, ok := p.Meta[MetaProtocolVersion]
	if !ok {
		return req, meta, false
	}
	_ = json.Unmarshal(raw, &meta.Version)
	meta.Capabilities = p.Meta[MetaClientCapabilities]
	var info struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if ci, ok := p.Meta[MetaClientInfo]; ok && json.Unmarshal(ci, &info) == nil && info.Name != "" {
		meta.Client = clipRunes(strings.TrimSuffix(info.Name+"/"+info.Version, "/"), MaxClientLen)
	}
	return req, meta, true
}

// IsBatch reports whether a body is a JSON array: a batch, which the modern
// revision does not carry (one message per POST).
func IsBatch(body []byte) bool {
	t := trimLeft(body)
	return len(t) > 0 && t[0] == '['
}

// UnsupportedVersion is the error for a version the server does not speak;
// its data lists the ones it does.
func UnsupportedVersion(requested string) *Error {
	return &Error{Code: CodeUnsupportedVersion, Message: "Unsupported protocol version",
		Data: map[string]any{"supported": AllVersions(), "requested": requested}}
}

// CheckModern holds a modern request to its revision: the required _meta, the
// version, and the headers that mirror the method and the name. nil means it
// may be dispatched; the Mcp-Param headers are the tool's to check
// (CheckParamHeaders), once the tool is known.
func CheckModern(h http.Header, req Request, meta RequestMeta) *Error {
	if req.JSONRPC != "2.0" || req.Method == "" {
		return Errorf(CodeInvalidRequest, "invalid request")
	}
	if meta.Version == "" || len(meta.Capabilities) == 0 || string(meta.Capabilities) == "null" {
		return Errorf(CodeInvalidParams, "params._meta must carry "+MetaProtocolVersion+" and "+MetaClientCapabilities)
	}
	if !IsModern(meta.Version) {
		return UnsupportedVersion(meta.Version)
	}
	if hv, ok := headerValue(h, HeaderProtocolVersion); !ok || hv != meta.Version {
		return Errorf(CodeHeaderMismatch, "Header mismatch: the "+HeaderProtocolVersion+" header does not match the body's protocol version")
	}
	if hm, ok := headerValue(h, HeaderMethod); !ok || hm != req.Method {
		return Errorf(CodeHeaderMismatch, "Header mismatch: the "+HeaderMethod+" header does not match the body's method")
	}
	if name, mirrored := mirroredName(req); mirrored {
		if hn, ok := headerValue(h, HeaderName); !ok || hn != name {
			return Errorf(CodeHeaderMismatch, "Header mismatch: the "+HeaderName+" header does not match the body")
		}
	}
	return nil
}

// mirroredName is the body value Mcp-Name mirrors: params.name of tools/call
// and prompts/get, params.uri of resources/read, params.taskId of the task
// methods.
func mirroredName(req Request) (string, bool) {
	var p struct {
		Name string `json:"name"`
		URI  string `json:"uri"`
	}
	switch req.Method {
	case "tools/call", "prompts/get":
		_ = json.Unmarshal(req.Params, &p)
		return p.Name, true
	case "resources/read":
		_ = json.Unmarshal(req.Params, &p)
		return p.URI, true
	case MethodTasksGet, MethodTasksUpdate, MethodTasksCancel:
		// The Tasks extension (Phase 66): the name is the task's id.
		return taskIDOf(req.Params), true
	}
	return "", false
}

const (
	b64Open  = "=?base64?"
	b64Close = "?="
)

// headerValue reads a mirrored header: exactly one, decoded from the
// =?base64?…?= form a client uses for a value that is not plain ASCII. A
// header that is absent, repeated, or carries what a plain value may not, is
// no value.
func headerValue(h http.Header, name string) (string, bool) {
	vs := h.Values(name)
	if len(vs) != 1 {
		return "", false
	}
	v := vs[0]
	if strings.HasPrefix(v, b64Open) && strings.HasSuffix(v, b64Close) && len(v) >= len(b64Open)+len(b64Close) {
		raw, err := base64.StdEncoding.DecodeString(v[len(b64Open) : len(v)-len(b64Close)])
		if err != nil {
			return "", false
		}
		return string(raw), true
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return "", false
		}
	}
	return v, true
}

// EncodeHeaderValue is how a value is mirrored into a header: as it is when it
// is plain printable ASCII, else as =?base64?…?=, which is also how a plain
// value that looks like that form is sent.
func EncodeHeaderValue(v string) string {
	plain := v == strings.TrimSpace(v) && !(strings.HasPrefix(v, b64Open) && strings.HasSuffix(v, b64Close))
	for i := 0; plain && i < len(v); i++ {
		plain = v[i] >= 0x20 && v[i] <= 0x7e
	}
	if plain {
		return v
	}
	return b64Open + base64.StdEncoding.EncodeToString([]byte(v)) + b64Close
}

// A headerParam is one tool parameter the tool's schema mirrors into a
// header (`x-mcp-header`): the property path from the arguments' root, and
// the name after Mcp-Param-.
type headerParam struct {
	path []string
	name string
}

// ErrHeaderAnnotation is a tool schema whose x-mcp-header annotations break
// the revision's rules. A client of the revision does not use such a tool.
var ErrHeaderAnnotation = errors.New("mcp: invalid x-mcp-header annotation")

const maxSchemaDepth = 32

// headerParams reads the x-mcp-header annotations of a tool's input schema.
// Each must name a header token, unique without regard to case, on a
// property of type string, integer or boolean reached from the root through
// `properties` alone; one anywhere else breaks the rules, and so does the
// whole schema.
func headerParams(schema json.RawMessage) ([]headerParam, error) {
	if len(schema) == 0 {
		return nil, nil
	}
	var root any
	if err := json.Unmarshal(schema, &root); err != nil {
		return nil, fmt.Errorf("%w: schema is not JSON", ErrHeaderAnnotation)
	}
	var out []headerParam
	seen := map[string]bool{}
	var walk func(node map[string]any, path []string, depth int) error
	walk = func(node map[string]any, path []string, depth int) error {
		if depth > maxSchemaDepth {
			return fmt.Errorf("%w: schema too deep", ErrHeaderAnnotation)
		}
		props, _ := node["properties"].(map[string]any)
		keys := make([]string, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sub, ok := props[k].(map[string]any)
			if !ok {
				continue
			}
			p := append(append([]string{}, path...), k)
			if raw, ok := sub["x-mcp-header"]; ok {
				name, _ := raw.(string)
				if !isToken(name) || seen[strings.ToLower(name)] {
					return fmt.Errorf("%w: %q on %s", ErrHeaderAnnotation, name, strings.Join(p, "."))
				}
				switch sub["type"] {
				case "string", "integer", "boolean":
				default:
					return fmt.Errorf("%w: %s is not a string, integer or boolean", ErrHeaderAnnotation, strings.Join(p, "."))
				}
				seen[strings.ToLower(name)] = true
				out = append(out, headerParam{path: p, name: name})
			}
			if err := walk(sub, p, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	obj, _ := root.(map[string]any)
	if obj != nil {
		if err := walk(obj, nil, 0); err != nil {
			return nil, err
		}
	}
	if n := countAnnotations(root, 0); n != len(out) {
		return nil, fmt.Errorf("%w: an annotation is not reached through properties", ErrHeaderAnnotation)
	}
	return out, nil
}

// countAnnotations counts every x-mcp-header key in a schema, wherever it is.
func countAnnotations(node any, depth int) int {
	if depth > maxSchemaDepth {
		return -1
	}
	n := 0
	switch v := node.(type) {
	case map[string]any:
		for k, sub := range v {
			if k == "x-mcp-header" {
				n++
			}
			c := countAnnotations(sub, depth+1)
			if c < 0 {
				return -1
			}
			n += c
		}
	case []any:
		for _, sub := range v {
			c := countAnnotations(sub, depth+1)
			if c < 0 {
				return -1
			}
			n += c
		}
	}
	return n
}

// isToken reports whether s is an HTTP field-name token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// ValidHeaderAnnotations reports whether a tool schema's x-mcp-header
// annotations keep the revision's rules.
func ValidHeaderAnnotations(schema json.RawMessage) error {
	_, err := headerParams(schema)
	return err
}

// valueAt reads the argument at path; ok is false when it is absent or null.
func valueAt(args map[string]any, path []string) (any, bool) {
	var cur any = args
	for _, k := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, cur != nil
}

// renderParam is an argument as its header carries it: a string as it is, an
// integer in decimal, a boolean as true or false. ok is false for any other
// value, which no header carries.
func renderParam(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1<<53 {
			return strconv.FormatInt(int64(x), 10), true
		}
	case json.Number:
		if _, err := x.Int64(); err == nil {
			return x.String(), true
		}
	}
	return "", false
}

// ParamHeaders are the Mcp-Param headers a tools/call with args carries
// under schema, name to encoded value. An argument that is absent or null has
// none.
func ParamHeaders(schema json.RawMessage, args map[string]any) (map[string]string, error) {
	params, err := headerParams(schema)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, p := range params {
		v, ok := valueAt(args, p.path)
		if !ok {
			continue
		}
		if s, ok := renderParam(v); ok {
			out[HeaderParamPrefix+p.name] = EncodeHeaderValue(s)
		}
	}
	return out, nil
}

// CheckParamHeaders holds a tools/call's Mcp-Param headers to its arguments
// under the tool's schema: every argument the schema mirrors has its header,
// equal once decoded (an integer compared as a number); one the call does not
// carry has none.
func CheckParamHeaders(h http.Header, schema json.RawMessage, args map[string]any) *Error {
	params, err := headerParams(schema)
	if err != nil {
		return Errorf(CodeHeaderMismatch, "Header mismatch: the tool's x-mcp-header annotations are invalid")
	}
	for _, p := range params {
		header := HeaderParamPrefix + p.name
		v, present := valueAt(args, p.path)
		want, renders := renderParam(v)
		if !present || !renders {
			if len(h.Values(header)) > 0 {
				return Errorf(CodeHeaderMismatch, "Header mismatch: "+header+" names a value the body does not carry")
			}
			continue
		}
		got, ok := headerValue(h, header)
		if !ok {
			return Errorf(CodeHeaderMismatch, "Header mismatch: "+header+" is required by the tool's schema")
		}
		if got == want {
			continue
		}
		if f, isNum := v.(float64); isNum {
			if g, err := strconv.ParseFloat(got, 64); err == nil && g == f {
				continue
			}
		}
		return Errorf(CodeHeaderMismatch, "Header mismatch: "+header+" does not match the body")
	}
	return nil
}

// ModernResult is a result as the modern revision sends it: the same fields,
// a resultType, and the server's identity in _meta.
func ModernResult(result any, serverInfo map[string]any) map[string]any {
	out := map[string]any{}
	switch r := result.(type) {
	case map[string]any:
		for k, v := range r {
			out[k] = v
		}
	case nil:
	default:
		raw, _ := json.Marshal(r)
		_ = json.Unmarshal(raw, &out)
	}
	if _, ok := out["resultType"]; !ok {
		out["resultType"] = ResultComplete
	}
	meta, _ := out["_meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	}
	meta[MetaServerInfo] = serverInfo
	out["_meta"] = meta
	return out
}

// RequestMetaFor is the _meta a client of the modern revision sends on every
// request: the version, its capabilities (none) and itself.
func RequestMetaFor(clientName, clientVersion string) map[string]any {
	return map[string]any{
		MetaProtocolVersion:    Modern,
		MetaClientCapabilities: map[string]any{},
		MetaClientInfo:         map[string]any{"name": clientName, "version": clientVersion},
	}
}
