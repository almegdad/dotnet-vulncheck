package vulncheck

import (
	"strings"
	"testing"
)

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
