package vulncheck

import "testing"

func TestNuGetVersionOrder(t *testing.T) {
	// Each version is newer than the one before it.
	ordered := []string{
		"0.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0-RC.1",
		"1.0.0", "1.0.0.1", "1.2", "1.10.0", "11.0.0-preview.1.26104.118", "11.0.0-rc.2", "11.0.0",
	}
	for i, a := range ordered {
		for j, b := range ordered {
			x, okX := parseNuGetVersion(a)
			y, okY := parseNuGetVersion(b)
			if !okX || !okY {
				t.Fatalf("cannot parse %q or %q", a, b)
			}
			if got := x.compare(y); (got < 0) != (i < j) || (got > 0) != (i > j) {
				t.Errorf("compare(%s, %s) = %d", a, b, got)
			}
		}
	}
	for _, same := range [][2]string{{"1.0", "1.0.0.0"}, {"1.0.0-RC", "1.0.0-rc"}, {"1.0.0+build.5", "1.0.0"}} {
		x, _ := parseNuGetVersion(same[0])
		y, _ := parseNuGetVersion(same[1])
		if x.compare(y) != 0 {
			t.Errorf("%s and %s should be equal", same[0], same[1])
		}
	}
}

func TestParseNuGetVersionRejectsOtherText(t *testing.T) {
	for _, s := range []string{"", "1.2.3.4.5", "v1.0", "1.0-", "1..2", ">=1.0", "1.0\x1b[2J", "1.0\n", "99999999999999999999999"} {
		if _, ok := parseNuGetVersion(s); ok {
			t.Errorf("%q should not be a version", s)
		}
	}
}
