package vulncheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeverityText(t *testing.T) {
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
		if got := severityText(tt.severity, true); got != tt.want {
			t.Errorf("severityText(%v, true) = %q, want %q", tt.severity, got, tt.want)
		}
		if got := severityText(tt.severity, false); got != tt.severity.String() {
			t.Errorf("severityText(%v, false) = %q, want plain text", tt.severity, got)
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
	if color, _ := startColor(file); color {
		t.Error("a redirected file must not get colors")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if color, _ := startColor(w); color {
		t.Error("a pipe must not get colors")
	}

	if color, _ := startColor(&strings.Builder{}); color {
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
