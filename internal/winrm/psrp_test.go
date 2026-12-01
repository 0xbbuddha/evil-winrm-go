package winrm

import "testing"

func TestTrimRightLines(t *testing.T) {
	in := "Name    \n  foo  \nbar\t\t\n"
	want := "Name\n  foo\nbar\n"
	if got := trimRightLines(in); got != want {
		t.Errorf("trimRightLines = %q, want %q", got, want)
	}
}
