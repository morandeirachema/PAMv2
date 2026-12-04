package cmdguard

import (
	"strings"
	"testing"
)

// The constructs that make a Windows command run something its text does not
// say are named; ordinary commands, quoted carets, plain variables and
// PowerShell's other switches pass.
func TestWindowsEvasion(t *testing.T) {
	for cmd, want := range map[string]string{
		"sh^utdown /r /t 0":                        "cmd escape (^)",
		`echo "ok" ^& shutdown /r`:                 "cmd escape (^)",
		"%COMSPEC:~-7,1%hutdown /r":                "variable substring",
		"set x=abc& echo %x:b=%":                   "variable substring",
		`cmd /v:on /c "set x=shut&& call !x!down"`: "delayed expansion",
		`CMD.EXE /Q /V /c echo !x!`:                "delayed expansion",
		"whoami\r\nshutdown /r":                    "control character",
		"whoami\nshutdown":                         "control character",
		"whoami\x00shutdown":                       "control character",
		"powershell -enc SQBFAFgA":                 "PowerShell encoded command",
		"powershell.exe -NoProfile -e SQBF":        "PowerShell encoded command",
		"PWSH -EncodedCommand SQBF":                "PowerShell encoded command",
		"powershell /ec SQBF":                      "PowerShell encoded command",
		"powershell -Encoded:SQBF":                 "PowerShell encoded command",
		"powershell -Command Stop-`Computer":       "PowerShell escape",
		"pwsh -c \"Restart-`Service spooler\"":     "PowerShell escape",
	} {
		got, found := WindowsEvasion(cmd)
		if !found || !strings.HasPrefix(got, want) {
			t.Fatalf("%q: got %q %v, want %q", cmd, got, found, want)
		}
	}
	for _, ok := range []string{
		"ipconfig /all",
		"whoami /groups",
		`findstr /v "^ERROR" C:\logs\app.log`,
		"cmd /c findstr /v foo bar.txt",
		"echo %COMPUTERNAME% %USERNAME%",
		"dir C:\\inetpub\\logs\t/s",
		`powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-Service | Where-Object Status -eq 'Running'"`,
		"powershell -File C:\\ops\\check.ps1 -Environment prod",
		"sc query spooler & net start",
	} {
		if got, found := WindowsEvasion(ok); found {
			t.Fatalf("%q refused as %q", ok, got)
		}
	}
}

// BlockedFold catches a pattern written in lower case against a command in
// any case, and blocks nothing Blocked would not on the lower-cased text.
func TestBlockedFold(t *testing.T) {
	g, err := Parse(strings.NewReader("\\bshutdown\\b\n\\bformat\\s+[a-z]:\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"shutdown /r", "SHUTDOWN /r", "ShutDown.exe /s", "FORMAT D: /q"} {
		if _, ok := g.BlockedFold(cmd); !ok {
			t.Fatalf("%q not blocked", cmd)
		}
	}
	if _, ok := g.Blocked("SHUTDOWN /r"); ok {
		t.Fatal("Blocked is case-sensitive; only BlockedFold folds")
	}
	if _, ok := g.BlockedFold("hostname"); ok {
		t.Fatal("benign command blocked")
	}
	var nilGuard *Guard
	if _, ok := nilGuard.BlockedFold("SHUTDOWN"); ok {
		t.Fatal("nil guard must block nothing")
	}
}
