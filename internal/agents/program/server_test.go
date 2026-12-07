package program

import "testing"

// Both listeners carry the time bounds of gap G39 and deliberately no
// WriteTimeout, which would cut a long brokered execution's response.
func TestHTTPServerTimeouts(t *testing.T) {
	s := newHTTPServer(":0", nil)
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.IdleTimeout <= 0 {
		t.Fatalf("timeouts not set: %+v", s)
	}
	if s.WriteTimeout != 0 {
		t.Fatal("WriteTimeout would cut long executions")
	}
}
