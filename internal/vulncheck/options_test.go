package vulncheck

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseOptionsPath(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, "App.sln", "Build.csproj")
	sln := filepath.Join(dir, "App.sln")
	t.Chdir(dir)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "no path uses the solution in the current directory", args: nil, want: sln},
		{name: "options only", args: []string{"--fail-on", "high"}, want: sln},
		{name: "path before options", args: []string{"App.sln", "--fail-on", "high"}, want: sln},
		{name: "path after options", args: []string{"--no-restore", sln}, want: sln},
		{name: "project file", args: []string{"Build.csproj"}, want: filepath.Join(dir, "Build.csproj")},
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

func TestFindInput(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  string
		err   string
	}{
		{"one solution", []string{"App.sln", "Build.csproj", "Other.csproj"}, "App.sln", ""},
		{"one project", []string{"App.csproj", "README.md"}, "App.csproj", ""},
		{"several solutions", []string{"A.sln", "B.slnx"}, "", "there are 2 solutions"},
		{"several projects", []string{"A.csproj", "B.fsproj"}, "", "there are 2 projects"},
		{"nothing", []string{"README.md"}, "", "there is no solution or project"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, tt.files...)
			opts, err := parseOptions([]string{dir}, io.Discard)
			if tt.err != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tt.err) || !strings.Contains(err.Error(), "\nhint: ") {
					t.Fatalf("error = %v, want %q and a hint", err, tt.err)
				}
				return
			}
			if want := filepath.Join(dir, tt.want); err != nil || opts.input != want {
				t.Errorf("input = %q, %v; want %q", opts.input, err, want)
			}
		})
	}
}
