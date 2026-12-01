package output

import "testing"

func TestTrimTrailingPerLine(t *testing.T) {
	in := "Name    \n  foo  \nbar\t\t\n"
	want := "Name\n  foo\nbar\n"
	if got := trimTrailingPerLine(in); got != want {
		t.Errorf("trimTrailingPerLine = %q, want %q", got, want)
	}
}
