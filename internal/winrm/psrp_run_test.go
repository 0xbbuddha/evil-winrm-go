package winrm

import (
	"errors"
	"testing"
)

func TestCmdShellBlocked(t *testing.T) {
	if !cmdShellBlocked(errors.New("open shell: received error response")) {
		t.Fatal("WSMan fault should trigger PSRP fallback")
	}
	if cmdShellBlocked(errors.New("http error 401: unauthorized")) {
		t.Fatal("auth failure must not trigger fallback")
	}
	if cmdShellBlocked(nil) {
		t.Fatal("nil must not trigger fallback")
	}
}

func TestSplitPathMarker(t *testing.T) {
	m := "@@M@@"
	out, path, ok := splitPathMarker("line1\nline2\n"+m+`C:\Users\x`+"\n", m)
	if !ok || out != "line1\nline2" || path != `C:\Users\x` {
		t.Fatalf("got out=%q path=%q ok=%v", out, path, ok)
	}
	// No output before the marker (e.g. a bare `cd`).
	if out, path, ok := splitPathMarker(m+`C:\`+"\n", m); !ok || out != "" || path != `C:\` {
		t.Fatalf("empty-output: out=%q path=%q ok=%v", out, path, ok)
	}
	// Marker missing (terminating error): path untracked.
	if out, _, ok := splitPathMarker("boom\n", m); ok || out != "boom" {
		t.Fatalf("missing-marker: out=%q ok=%v", out, ok)
	}
}

func TestSplitOutErr(t *testing.T) {
	tok := "@@T@@"
	stdout, stderr := splitOutErr(tok+"O"+"AQID"+tok+"E"+"NOFILE"+"\n", tok)
	if stdout != "AQID" || stderr != "NOFILE" {
		t.Fatalf("got stdout=%q stderr=%q", stdout, stderr)
	}
	// stdout only.
	if stdout, stderr := splitOutErr(tok+"O"+"hi"+tok+"E", tok); stdout != "hi" || stderr != "" {
		t.Fatalf("stdout-only: %q %q", stdout, stderr)
	}
}
