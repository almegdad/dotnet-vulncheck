package vulncheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeverityStyle(t *testing.T) {
	tests := []struct {
		severity severity
		want     string
	}{
		{severityCritical, "\x1b[91mCritical\x1b[0m"},
		{severityHigh, "\x1b[31mHigh\x1b[0m"},
		{severityModerate, "\x1b[33mModerate\x1b[0m"},
		{severityLow, "Low"},
	}
	for _, tt := range tests {
		if got := textStyle(true).severity(tt.severity); got != tt.want {
			t.Errorf("textStyle(true).severity(%v) = %q, want %q", tt.severity, got, tt.want)
		}
		if got := textStyle(false).severity(tt.severity); got != tt.severity.String() {
			t.Errorf("textStyle(false).severity(%v) = %q, want plain text", tt.severity, got)
		}
	}
}

func TestNoColorOutsideTerminal(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")

	file, err := os.Create(filepath.Join(t.TempDir(), "log.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if style, _ := startColor(file); style {
		t.Error("a redirected file must not get colors")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if style, _ := startColor(w); style {
		t.Error("a pipe must not get colors")
	}

	if style, _ := startColor(&strings.Builder{}); style {
		t.Error("a writer that is not a file must not get colors")
	}
}

func TestIsSafeLink(t *testing.T) {
	for address, want := range map[string]bool{
		"https://github.com/advisories/GHSA-9j88-vvj5-vhgr": true,
		"http://example.com":            false,
		"file:///C:/Windows":            false,
		"javascript:alert(1)":           false,
		"https://":                      false,
		"":                              false,
		"https://example.com/\x1b[2J":   false,
		"https://example.com/\x07":      false,
		"https://example.com/a b":       false,
		"https://example.com/\u202egpj": false,
	} {
		if got := isSafeLink(address); got != want {
			t.Errorf("isSafeLink(%q) = %v, want %v", address, got, want)
		}
	}
}

func TestPrintable(t *testing.T) {
	if got, want := printable("error\r\n\tApp\x1b[2J \u009b31mé\x07\n"), "error\n\tApp[2J 31mé\n"; got != want {
		t.Errorf("printable = %q, want %q", got, want)
	}
}
