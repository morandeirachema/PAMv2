package mcp

import "testing"

func TestContainsMethod(t *testing.T) {
	cases := map[string]bool{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`:                                             true,
		` [{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"initialize"}]`: true,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`:                                                 false,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`:                                                   false,
		`[`:       false,
		``:        false,
		`garbage`: false,
	}
	for body, want := range cases {
		if got := ContainsMethod([]byte(body), "initialize"); got != want {
			t.Errorf("%s: got %v want %v", body, got, want)
		}
	}
}
