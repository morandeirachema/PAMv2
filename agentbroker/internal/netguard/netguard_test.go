package netguard_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/netguard"
)

func TestClass(t *testing.T) {
	for addr, want := range map[string]string{
		"93.184.216.34":          "",
		"203.0.113.10":           "", // documentation range: not anyone's network
		"2606:2800:220:1::1":     "",
		"127.0.0.1":              netguard.Loopback,
		"127.255.255.254":        netguard.Loopback,
		"::1":                    netguard.Loopback,
		"10.0.0.1":               netguard.Private,
		"172.16.0.1":             netguard.Private,
		"172.31.255.255":         netguard.Private,
		"172.32.0.1":             "",
		"192.168.1.1":            netguard.Private,
		"100.64.0.1":             netguard.Shared,
		"100.100.100.200":        netguard.Shared, // a cloud's metadata address
		"169.254.169.254":        netguard.LinkLocal,
		"fe80::1":                netguard.LinkLocal,
		"fd00:ec2::254":          netguard.UniqueLocal,
		"fc00::1":                netguard.UniqueLocal,
		"0.0.0.0":                netguard.Unspecified,
		"::":                     netguard.Unspecified,
		"0.1.2.3":                netguard.Reserved,
		"192.0.0.8":              netguard.Reserved,
		"198.18.0.1":             netguard.Reserved,
		"240.0.0.1":              netguard.Reserved,
		"255.255.255.255":        netguard.Reserved,
		"224.0.0.1":              netguard.LinkLocal, // link-local multicast
		"239.1.1.1":              netguard.Multicast,
		"ff02::1":                netguard.LinkLocal,
		"ff05::2":                netguard.Multicast,
		"::ffff:127.0.0.1":       netguard.Loopback,  // IPv4-mapped
		"::ffff:10.0.0.1":        netguard.Private,   // IPv4-mapped
		"64:ff9b::7f00:1":        netguard.Loopback,  // NAT64 of 127.0.0.1
		"64:ff9b::a9fe:a9fe":     netguard.LinkLocal, // NAT64 of 169.254.169.254
		"64:ff9b::5db8:d822":     "",                 // NAT64 of 93.184.216.34
		"2002:7f00:1::1":         netguard.Loopback,  // 6to4 of 127.0.0.1
		"2002:a00:1::1":          netguard.Private,   // 6to4 of 10.0.0.1
		"2002:5db8:d822::1":      "",                 // 6to4 of 93.184.216.34
		"::ffff:169.254.169.254": netguard.LinkLocal,
	} {
		if got := netguard.Class(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Class(%s) = %q, want %q", addr, got, want)
		}
	}
	if netguard.Class(netip.Addr{}) == "" {
		t.Error("the zero address reads as public")
	}
}

// names is a resolver that answers from a table and counts.
type names struct {
	mu    sync.Mutex
	table map[string][]string
	asked map[string]int
}

func (n *names) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.asked == nil {
		n.asked = map[string]int{}
	}
	n.asked[host]++
	raw, ok := n.table[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	var out []netip.Addr
	for _, r := range raw {
		out = append(out, netip.MustParseAddr(r))
	}
	return out, nil
}

var table = map[string][]string{
	"mcp.example":       {"203.0.113.10"},
	"as.example":        {"203.0.113.9"},
	"meta.example":      {"169.254.169.254"},
	"inside.example":    {"10.0.0.5"},
	"local.example":     {"127.0.0.1"},
	"rebind.example":    {"203.0.113.5", "10.0.0.5"},
	"mapped.example":    {"::ffff:127.0.0.1"},
	"idp.internal":      {"10.0.0.9"},
	"mcp.internal":      {"10.1.0.5"},
	"as.internal":       {"10.2.0.9"},
	"lab.internal":      {"192.168.7.7"},
	"ula.internal":      {"fd12:3456:789a::5"},
	"ula-near.internal": {"fd12:3456:789a:1::9"},
	"ula-far.internal":  {"fd12:3456:789b::9"},
	"empty.example":     {},
}

// TestCheck: what a server-named host may resolve to, by where the target
// the fetch is made for lives, and what the operator listed.
func TestCheck(t *testing.T) {
	g := netguard.New([]string{"idp.internal", "192.168.50.2", "IDP-2.Internal"})
	n := &names{table: table}
	g.Lookup = n.lookup
	for name, c := range map[string]struct {
		home, host string
		class      string // "" = allowed
	}{
		// A public upstream may send PAMvMCP nowhere inside.
		"public → public":                       {"https://mcp.example/mcp", "as.example", ""},
		"public → its own host":                 {"https://mcp.example/mcp", "mcp.example", ""},
		"public → loopback":                     {"https://mcp.example/mcp", "127.0.0.1", netguard.Loopback},
		"public → ::1":                          {"https://mcp.example/mcp", "::1", netguard.Loopback},
		"public → the metadata address":         {"https://mcp.example/mcp", "169.254.169.254", netguard.LinkLocal},
		"public → a name for the metadata":      {"https://mcp.example/mcp", "meta.example", netguard.LinkLocal},
		"public → a name for a private address": {"https://mcp.example/mcp", "inside.example", netguard.Private},
		"public → a name for loopback":          {"https://mcp.example/mcp", "local.example", netguard.Loopback},
		"public → a name with two answers":      {"https://mcp.example/mcp", "rebind.example", netguard.Private},
		"public → IPv4-mapped loopback":         {"https://mcp.example/mcp", "mapped.example", netguard.Loopback},
		"public → NAT64 of loopback":            {"https://mcp.example/mcp", "64:ff9b::7f00:1", netguard.Loopback},
		"public → unspecified":                  {"https://mcp.example/mcp", "0.0.0.0", netguard.Unspecified},
		"public → a listed host":                {"https://mcp.example/mcp", "idp.internal", ""},
		"public → a listed host, other case":    {"https://mcp.example/mcp", "IDP.Internal", ""},
		"public → a listed address":             {"https://mcp.example/mcp", "192.168.50.2", ""},
		"public → beside a listed address":      {"https://mcp.example/mcp", "192.168.50.3", netguard.Private},
		// A private upstream may have its authorization server beside it.
		"private → the same block":         {"https://mcp.internal/mcp", "as.internal", ""},
		"private → a literal beside it":    {"https://mcp.internal/mcp", "10.200.1.1", ""},
		"private → another block":          {"https://mcp.internal/mcp", "lab.internal", netguard.Private},
		"private → loopback":               {"https://mcp.internal/mcp", "127.0.0.1", netguard.Loopback},
		"private → the metadata address":   {"https://mcp.internal/mcp", "169.254.169.254", netguard.LinkLocal},
		"private → public":                 {"https://mcp.internal/mcp", "as.example", ""},
		"private literal → the same block": {"https://10.1.0.5:8443/mcp", "10.9.9.9", ""},
		"loopback → loopback":              {"http://127.0.0.1:9000/mcp", "127.0.0.1", ""},
		"loopback → a name for loopback":   {"http://127.0.0.1:9000/mcp", "local.example", ""},
		"loopback → ::1":                   {"http://127.0.0.1:9000/mcp", "::1", ""},
		"loopback → private":               {"http://127.0.0.1:9000/mcp", "10.0.0.5", netguard.Private},
		"loopback → the metadata address":  {"http://127.0.0.1:9000/mcp", "169.254.169.254", netguard.LinkLocal},
		"unique-local → the same /48":      {"https://ula.internal/mcp", "ula-near.internal", ""},
		"unique-local → another /48":       {"https://ula.internal/mcp", "ula-far.internal", netguard.UniqueLocal},
		// Link-local is reached as the target's own host, never as a neighbour.
		"link-local → itself":      {"https://169.254.10.10/mcp", "169.254.10.10", ""},
		"link-local → a neighbour": {"https://169.254.10.10/mcp", "169.254.169.254", netguard.LinkLocal},
		// No target named: nothing private that is not listed.
		"no home → public":   {"", "as.example", ""},
		"no home → loopback": {"", "127.0.0.1", netguard.Loopback},
		"no home → private":  {"", "inside.example", netguard.Private},
		"no home → listed":   {"", "idp.internal", ""},
		// A home that does not resolve vouches for nothing.
		"unresolvable home → private": {"https://gone.example/mcp", "inside.example", netguard.Private},
	} {
		ctx := context.Background()
		if c.home != "" {
			ctx = netguard.WithHome(ctx, c.home)
		}
		addrs, err := g.Check(ctx, c.host)
		var refused *netguard.Refused
		switch {
		case c.class == "" && (err != nil || len(addrs) == 0):
			t.Errorf("%s: %v, want it allowed", name, err)
		case c.class != "" && (!errors.As(err, &refused) || refused.Class != c.class):
			t.Errorf("%s: %v %v, want a refusal of a %s address", name, addrs, err, c.class)
		case c.class != "" && !strings.Contains(err.Error(), "PAM_OAUTH_PRIVATE_HOSTS"):
			t.Errorf("%s: the refusal does not say how to allow it: %v", name, err)
		}
	}
	for _, host := range []string{"nowhere.example", "empty.example", ""} {
		if _, err := g.Check(context.Background(), host); err == nil {
			t.Errorf("%q, which resolves to nothing, was allowed", host)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	for raw, want := range map[string]string{
		"idp.internal": "idp.internal", " IDP.Internal ": "idp.internal", "10.0.0.9": "10.0.0.9", "[fd00::1]": "fd00::1", "::ffff:10.0.0.9": "10.0.0.9", "my_host": "my_host",
	} {
		if got, err := netguard.NormalizeHost(raw); err != nil || got != want {
			t.Errorf("NormalizeHost(%q) = %q %v, want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "https://idp.internal", "idp.internal:8443", "idp.internal/path", "*.internal", ".internal", "internal.", "a..b", "host name", strings.Repeat("a", 254)} {
		if got, err := netguard.NormalizeHost(raw); err == nil {
			t.Errorf("NormalizeHost(%q) = %q, want it refused", raw, got)
		}
	}
	// An entry that is not a host vouches for nothing.
	g := netguard.New([]string{"*.internal", "https://idp.internal"})
	g.Lookup = (&names{table: table}).lookup
	if _, err := g.Check(context.Background(), "idp.internal"); err == nil {
		t.Error("a pattern in the list allowed a host")
	}
}

// TestNothingIsSentWhenRefused: a real server on loopback. A fetch made for
// a public target is refused before a connection exists; the same fetch for
// a target on loopback, or with the host listed, is served. A connection is
// never carried from one target's leave to another's.
func TestNothingIsSentWhenRefused(t *testing.T) {
	var hits, conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	g := netguard.New(nil)
	g.Lookup = (&names{table: table}).lookup
	client := &http.Client{Transport: g.Transport(http.DefaultTransport.(*http.Transport))}
	get := func(ctx context.Context) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/.well-known/oauth-authorization-server", nil)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	public := netguard.WithHome(context.Background(), "https://mcp.example/mcp")
	local := netguard.WithHome(context.Background(), srv.URL)

	var refused *netguard.Refused
	if err := get(public); !errors.As(err, &refused) || refused.Class != netguard.Loopback {
		t.Fatalf("a public target's fetch of a loopback URL: %v", err)
	}
	if err := get(context.Background()); !errors.As(err, &refused) {
		t.Fatalf("a fetch for no target at all: %v", err)
	}
	if hits.Load() != 0 || conns.Load() != 0 {
		t.Fatalf("a refused fetch reached the server: %d requests on %d connections", hits.Load(), conns.Load())
	}
	if err := get(local); err != nil {
		t.Fatalf("a loopback target's fetch of a loopback URL: %v", err)
	}
	// The connection that served it is gone: the next fetch, for the public
	// target, finds none to ride and is refused again.
	if err := get(public); !errors.As(err, &refused) {
		t.Fatalf("after an allowed fetch, the public target's: %v", err)
	}
	if err := get(local); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 || conns.Load() != 2 {
		t.Fatalf("%d requests on %d connections, want 2 on 2", hits.Load(), conns.Load())
	}
	listed := netguard.New([]string{"127.0.0.1"})
	client = &http.Client{Transport: listed.Transport(http.DefaultTransport.(*http.Transport))}
	if err := get(public); err != nil || hits.Load() != 3 {
		t.Fatalf("a listed host: %v, %d requests", err, hits.Load())
	}
}

// TestTheConnectionIsPinned: the name is resolved once, and the connection is
// made to what that answer was. A resolver that answers differently the
// second time (DNS rebinding) is never asked a second time.
func TestTheConnectionIsPinned(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, r.Host)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	// rebinding.example is public when it is checked and loopback ever after.
	var asked atomic.Int64
	var mu sync.Mutex
	var dialed []string
	g := netguard.New(nil)
	g.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "rebinding.example" {
			return nil, errors.New("no such host")
		}
		if asked.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	g.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		return nil, errors.New("unreachable from a test")
	}
	client := &http.Client{Transport: g.Transport(http.DefaultTransport.(*http.Transport))}
	req, _ := http.NewRequestWithContext(netguard.WithHome(context.Background(), "https://mcp.example/mcp"), http.MethodGet, "http://rebinding.example:"+port+"/token", nil)
	if _, err := client.Do(req); err == nil {
		t.Fatal("the fetch reached something")
	}
	if asked.Load() != 1 || len(dialed) != 1 || dialed[0] != "203.0.113.7:"+port || hits.Load() != 0 {
		t.Fatalf("resolved %d times, dialed %v, the loopback server saw %d requests", asked.Load(), dialed, hits.Load())
	}

	// And an allowed name is connected to by the address checked, with the
	// request still addressed to the name.
	asked.Store(0)
	pinned := netguard.New([]string{"as.internal"})
	pinned.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "as.internal" {
			return nil, errors.New("no such host")
		}
		asked.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	client = &http.Client{Transport: pinned.Transport(http.DefaultTransport.(*http.Transport))}
	resp, err := client.Get("http://as.internal:" + port + "/token")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	nr, _ := resp.Body.Read(buf)
	if got := string(buf[:nr]); got != "as.internal:"+port || asked.Load() != 1 || hits.Load() != 1 {
		t.Fatalf("the server was asked as %q, the name resolved %d times, %d requests", got, asked.Load(), hits.Load())
	}
}

// TestIPv6RangesThatAreNobodysInternet (gap G77): the IPv6 ranges that are
// inward, translated to an IPv4 address the name does not show, or routed
// nowhere on the Internet are classed, so a server cannot name one and be
// taken for a public host. A public address stays one.
func TestIPv6RangesThatAreNobodysInternet(t *testing.T) {
	for addr, want := range map[string]string{
		"fec0::1":              netguard.Reserved, // site-local, deprecated and still routed inside some networks
		"feff::1":              netguard.Reserved,
		"64:ff9b:1::a00:1":     netguard.Reserved, // local-use NAT64: the IPv4 address behind it is the network's own
		"::10.0.0.1":           netguard.Reserved, // IPv4-compatible
		"::169.254.169.254":    netguard.Reserved,
		"2001::1":              netguard.Reserved, // Teredo
		"100::1":               netguard.Reserved, // discard-only
		"::1":                  netguard.Loopback,
		"::":                   netguard.Unspecified,
		"fe80::1":              netguard.LinkLocal,
		"fd00::1":              netguard.UniqueLocal,
		"64:ff9b::a00:1":       netguard.Private, // the well-known NAT64 prefix carries 10.0.0.1
		"64:ff9b::808:808":     "",               // and 8.8.8.8
		"2606:4700:4700::1111": "",
		"2001:4860:4860::8888": "",
		"2a00:1450:4001::1":    "",
		"8.8.8.8":              "",
		"203.0.114.1":          "",
	} {
		if got := netguard.Class(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s is classed %q, want %q", addr, got, want)
		}
	}
	// Named by a server, such an address is refused; it is never anyone's
	// neighbour, and is reached only by being listed.
	g := netguard.New([]string{"fec0::53"})
	g.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("no resolver in this test")
	}
	ctx := netguard.WithHome(context.Background(), "http://[fec0::10]/mcp")
	var refused *netguard.Refused
	if _, err := g.Check(ctx, "fec0::99"); !errors.As(err, &refused) || refused.Class != netguard.Reserved {
		t.Fatalf("a site-local address beside a site-local target: %v", err)
	}
	if _, err := g.Check(context.Background(), "64:ff9b:1::a00:1"); !errors.As(err, &refused) {
		t.Fatalf("a local-use NAT64 address: %v", err)
	}
	if _, err := g.Check(ctx, "fec0::53"); err != nil {
		t.Fatalf("a listed host: %v", err)
	}
	if _, err := g.Check(ctx, "fec0::10"); err != nil {
		t.Fatalf("the target's own host: %v", err)
	}
}
