// Package netguard keeps a fetch PAMvMCP was told to make from being turned
// inward (Phase 63). An upstream that takes an OAuth login names where its
// metadata is, and its authorization server names where to register, where
// to trade a code and where to revoke: URLs PAMvMCP fetches from inside the
// operator's network, on the word of a server that may be hostile or
// compromised. Left alone, such a server could point those fetches at a
// loopback admin port, a cloud metadata address or a neighbour only PAMvMCP
// can reach (server-side request forgery).
//
// A Guard resolves the host first, refuses an address that is not public
// unless the operator vouched for it, and then connects to the address it
// checked and to no other, so a name that answers differently a moment later
// (DNS rebinding) changes nothing.
//
// What an operator vouches for:
//   - a host listed in PAM_OAUTH_PRIVATE_HOSTS;
//   - the target's own host, which they registered;
//   - an address on the same private network as the target's own: an
//     upstream that lives on a private network may well have its
//     authorization server beside it.
//
// A link-local address (the cloud metadata range), an unspecified one and the
// reserved ranges are never reached by neighbourhood: only as the target's
// own host or by being listed.
//
// Standard library only. This is not a general egress filter: URLs the
// operator configured (a target's URL, an issuer's jwks_url, an oauth_client
// token_url) are theirs, and are not held to it.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// Address classes Class names. Public is the empty string.
const (
	Loopback    = "loopback"
	Private     = "private"      // RFC 1918
	UniqueLocal = "unique-local" // RFC 4193
	Shared      = "shared"       // RFC 6598, carrier-grade NAT
	LinkLocal   = "link-local"   // RFC 3927 and fe80::/10: where cloud metadata lives
	Unspecified = "unspecified"
	Multicast   = "multicast"
	Reserved    = "reserved"
)

var (
	rfc1918 = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	shared  = netip.MustParsePrefix("100.64.0.0/10")
	ula     = netip.MustParsePrefix("fc00::/7")
	// Ranges that are neither public nor anyone's network: "this network",
	// the IETF protocol block, the benchmarking block, and the old class E
	// with the broadcast address.
	reserved = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4")}
	// The IPv6 ranges that are no public host either (gap G77): site-local
	// addresses, deprecated and still routed inside some networks; the
	// local-use NAT64 prefix (RFC 8215) and the IPv4-compatible form, behind
	// which is an IPv4 address the name does not show; Teredo, a tunnel to
	// one; and the discard-only block. The documentation blocks, of either
	// family, are routed nowhere and are left as they were.
	reserved6 = []netip.Prefix{netip.MustParsePrefix("fec0::/10"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("100::/64")}
	// IPv6 prefixes that carry an IPv4 address inside: NAT64 (RFC 6052) and
	// 6to4 (RFC 3056). The address reached is the one inside.
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
	sixTo4 = netip.MustParsePrefix("2002::/16")
)

// Class says what kind of inward address a is, or "" for a public one. An
// IPv4 address written as IPv6 (mapped, NAT64, 6to4) is the IPv4 address.
func Class(a netip.Addr) string {
	if !a.IsValid() {
		return Reserved
	}
	a = embedded(a.Unmap())
	switch {
	case a.IsUnspecified():
		return Unspecified
	case a.IsLoopback():
		return Loopback
	case a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast():
		return LinkLocal
	case a.IsMulticast():
		return Multicast
	case a.Is4() && within(a, rfc1918...):
		return Private
	case a.Is4() && shared.Contains(a):
		return Shared
	case a.Is4() && within(a, reserved...):
		return Reserved
	case a.Is6() && ula.Contains(a):
		return UniqueLocal
	case a.Is6() && within(a, reserved6...):
		// After the unspecified and loopback addresses, which ::/96 holds.
		return Reserved
	}
	return ""
}

// embedded is the IPv4 address a NAT64 or 6to4 address carries, or a itself.
func embedded(a netip.Addr) netip.Addr {
	if !a.Is6() {
		return a
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	case sixTo4.Contains(a):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
	}
	return a
}

func within(a netip.Addr, prefixes ...netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// sameNetwork reports whether a is on the private network h is on: both
// loopback, both in one RFC 1918 block, both in the shared block, or both in
// one unique-local /48. Never for any other class.
func sameNetwork(a, h netip.Addr) bool {
	a, h = embedded(a.Unmap()), embedded(h.Unmap())
	class := Class(a)
	if class == "" || class != Class(h) {
		return false
	}
	switch class {
	case Loopback, Shared:
		return true
	case Private:
		for _, p := range rfc1918 {
			if p.Contains(a) {
				return p.Contains(h)
			}
		}
	case UniqueLocal:
		pa, _ := a.Prefix(48)
		return pa.Contains(h)
	}
	return false
}

// Refused is a fetch not made: Host resolved to Addr, an address of Class
// nobody vouched for.
type Refused struct {
	Host  string
	Addr  netip.Addr
	Class string
}

func (r *Refused) Error() string {
	where := fmt.Sprintf("%s resolves to %s, a %s address,", r.Host, r.Addr, r.Class)
	if r.Host == r.Addr.String() {
		where = fmt.Sprintf("%s is a %s address", r.Host, r.Class)
	}
	return "netguard: " + where + " and a server named it: refused (list the host in PAM_OAUTH_PRIVATE_HOSTS if it is yours)"
}

// Guard decides which addresses a server-named URL may reach. Lookup and
// Dial are the resolver and the dialer; tests replace them.
type Guard struct {
	hosts  map[string]bool
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
}

// New returns a guard that lets the listed hosts be reached wherever they
// resolve. Each is a host name or an address, as NormalizeHost returns it.
func New(privateHosts []string) *Guard {
	g := &Guard{hosts: map[string]bool{}}
	for _, h := range privateHosts {
		if n, err := NormalizeHost(h); err == nil {
			g.hosts[n] = true
		}
	}
	g.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	g.Dial = (&net.Dialer{}).DialContext
	return g
}

// NormalizeHost holds one entry of PAM_OAUTH_PRIVATE_HOSTS to a host: a DNS
// name or an IP address, lower-cased, with no scheme, port, path or
// wildcard. A list entry vouches for one host, not for a pattern.
func NormalizeHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return a.Unmap().String(), nil
	}
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return "", fmt.Errorf("%q is not a host name or an address", raw)
	}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		default:
			return "", fmt.Errorf("%q is not a host name or an address (a host only: no scheme, port, path or wildcard)", raw)
		}
	}
	return h, nil
}

type homeKey struct{}

// WithHome marks ctx with the URL of the target the fetches are made for:
// the one host the operator registered themselves. A fetch made without it
// reaches no private address that is not listed.
func WithHome(ctx context.Context, targetURL string) context.Context {
	u, err := url.Parse(targetURL)
	if err != nil || u.Hostname() == "" {
		return ctx
	}
	return context.WithValue(ctx, homeKey{}, hostKey(u.Hostname()))
}

func homeOf(ctx context.Context) string {
	h, _ := ctx.Value(homeKey{}).(string)
	return h
}

// hostKey is a URL's host as it is compared: lower-cased, an address in its
// plain form.
func hostKey(host string) string {
	host = strings.ToLower(host)
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	return host
}

// resolve is the addresses of host: itself when it is one, else what the
// resolver answers.
func (g *Guard) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	addrs, err := g.Lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("netguard: %s could not be resolved", host)
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("netguard: %s resolves to no address", host)
	}
	return addrs, nil
}

// Check resolves host and returns the addresses a fetch of it may connect
// to, or the refusal. Every address the name resolves to must be allowed: a
// name that answers with a public address and a private one is refused whole,
// since which one a connection would take is not PAMvMCP's to choose.
func (g *Guard) Check(ctx context.Context, host string) ([]netip.Addr, error) {
	host = hostKey(host)
	if host == "" {
		return nil, errors.New("netguard: no host")
	}
	addrs, err := g.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	home := homeOf(ctx)
	vouched := g.hosts[host] || (home != "" && host == home)
	var homeAddrs []netip.Addr
	var homeDone bool
	for _, a := range addrs {
		class := Class(a)
		if class == "" || vouched {
			continue
		}
		if !homeDone {
			homeDone = true
			if home != "" {
				// A home that does not resolve vouches for nothing.
				homeAddrs, _ = g.resolve(ctx, home)
			}
		}
		beside := false
		for _, h := range homeAddrs {
			if sameNetwork(a, h) {
				beside = true
				break
			}
		}
		if !beside {
			return nil, &Refused{Host: host, Addr: a, Class: class}
		}
	}
	return addrs, nil
}

// Transport is base held to the guard: each request's host is checked, and
// the connection is made to an address that passed and to no other. Nothing
// is sent for a request that is refused. A connection serves one request, so
// none made under one target's leave is reused under another's.
//
// When base sends the request through a proxy, the host is still resolved
// and checked here, but it is the proxy that connects, and it resolves the
// name itself: the address is checked and not pinned.
func (g *Guard) Transport(base *http.Transport) http.RoundTripper {
	return &transport{g: g, base: base}
}

type transport struct {
	g    *Guard
	base *http.Transport
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	addrs, err := t.g.Check(req.Context(), req.URL.Hostname())
	if err != nil {
		return nil, err
	}
	tr := t.base.Clone()
	tr.DisableKeepAlives = true
	proxied := false
	if t.base.Proxy != nil {
		via, err := t.base.Proxy(req)
		if err != nil {
			return nil, err
		}
		proxied = via != nil
	}
	if !proxied {
		tr.Proxy = nil
		dial := t.g.Dial
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var last error
			for _, a := range addrs {
				c, err := dial(ctx, network, net.JoinHostPort(a.String(), port))
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		}
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		tr.CloseIdleConnections()
		return nil, err
	}
	resp.Body = &body{ReadCloser: resp.Body, done: tr.CloseIdleConnections}
	return resp, nil
}

// body closes the one-request transport with the response it served.
type body struct {
	io.ReadCloser
	done func()
}

func (b *body) Close() error {
	err := b.ReadCloser.Close()
	b.done()
	return err
}
