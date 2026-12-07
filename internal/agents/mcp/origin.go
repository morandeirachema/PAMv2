package mcp

import (
	"fmt"
	"net/url"
	"strings"
)

// Every revision of the Streamable HTTP transport has a server validate the
// Origin header of every request, against DNS rebinding: a page a browser
// loaded from elsewhere must not drive a server it can reach. PAMvMCP refuses
// one that is present and not allowed with 403 (Phase 55).

// NormalizeOrigin reads a web origin as a browser sends it in an Origin
// header: scheme://host[:port], http or https, with nothing after
// the host. The scheme and host are lowered and a default port dropped, so
// one origin has one spelling.
func NormalizeOrigin(o string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(o))
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%q is not an origin (scheme://host[:port])", o)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("%q is not an http or https origin", o)
	}
	host := strings.ToLower(u.Host)
	if p := u.Port(); (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
		host = strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return scheme + "://" + host, nil
}
