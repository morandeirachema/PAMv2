package auditfwd

import "testing"

// Header fields are clipped to PRINTUSASCII and the structured data escaped.
func TestSyslogFields(t *testing.T) {
	if syslogField("", 10) != "-" || syslogField("a b\tc\x7f", 10) != "abc" || len(syslogField("xxxxxxxxxxxxxxxx", 5)) != 5 {
		t.Fatal("syslogField")
	}
	if sdEscape(`a"b\c]d`) != `a\"b\\c\]d` {
		t.Fatalf("sdEscape %q", sdEscape(`a"b\c]d`))
	}
	if _, err := NewSyslog(SyslogConfig{Network: "tls", Addr: "no-port"}); err == nil {
		t.Fatal("host without a port accepted")
	}
}
