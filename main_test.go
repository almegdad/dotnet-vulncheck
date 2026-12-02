package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestParseOptionsPath(t *testing.T) {
	dir := t.TempDir()
	sln := filepath.Join(dir, "App.sln")
	if err := os.WriteFile(sln, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no path uses the current directory", args: nil, want: dir},
		{name: "options only", args: []string{"--fail-on", "high"}, want: dir},
		{name: "path before options", args: []string{"App.sln", "--fail-on", "high"}, want: sln},
		{name: "path after options", args: []string{"--no-restore", sln}, want: sln},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, err := parseOptions(tt.args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if opts.input != tt.want {
				t.Errorf("input = %q, want %q", opts.input, tt.want)
			}
		})
	}

	opts, err := parseOptions([]string{"App.sln", "--fail-on", "high", "--no-restore"}, io.Discard)
	if err != nil || opts.failOn != severityHigh || !opts.noRestore {
		t.Errorf("options after the path were not parsed: %+v, %v", opts, err)
	}
	if _, err := parseOptions([]string{"App.sln", "Other.sln"}, io.Discard); err == nil {
		t.Error("two paths should be rejected")
	}
}
