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

func TestVersionPrintsOneLineAndSkipsTheScan(t *testing.T) {
	t.Chdir(t.TempDir()) // no project here, so a scan would fail

	var stdout, stderr strings.Builder
	if code := Run([]string{"--version"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr.String())
	}
	if out := stdout.String(); out != version()+"\n" || strings.TrimSpace(out) == "" {
		t.Errorf("stdout = %q, want the version on one line", out)
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr: %s", stderr.String())
	}
}

func TestDirectoryWithoutSingleSolutionIsLeftToDotnet(t *testing.T) {
	for name, files := range map[string][]string{
		"project only":    {"App.csproj"},
		"two solutions":   {"A.sln", "B.slnx"},
		"no project file": nil,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, files...)
			opts, err := parseOptions([]string{dir}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if opts.input != dir {
				t.Errorf("input = %q, want the directory %q", opts.input, dir)
			}
		})
	}
}
