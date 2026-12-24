package vulncheck

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"
)

// nugetVersion is a parsed NuGet version: up to four numbers and an optional
// prerelease label, such as 4.7.1.1 or 11.0.0-rc.2.
type nugetVersion struct {
	numbers    [4]uint64
	prerelease []string // lower case, because NuGet ignores case
}

// The strict pattern also keeps text from an outside service safe to print.
var nugetVersionPattern = regexp.MustCompile(`^(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$`)

func parseNuGetVersion(s string) (nugetVersion, bool) {
	var v nugetVersion
	match := nugetVersionPattern.FindStringSubmatch(s)
	if match == nil {
		return v, false
	}
	for i, part := range strings.Split(match[1], ".") {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return v, false
		}
		v.numbers[i] = n
	}
	if match[2] != "" {
		v.prerelease = strings.Split(strings.ToLower(match[2]), ".")
	}
	return v, true
}

// compare returns a negative number when v is older than other, 0 when they are
// the same version, and a positive number when v is newer.
func (v nugetVersion) compare(other nugetVersion) int {
	for i := range v.numbers {
		if c := cmp.Compare(v.numbers[i], other.numbers[i]); c != 0 {
			return c
		}
	}

	// A release is newer than its own prereleases.
	if len(v.prerelease) == 0 || len(other.prerelease) == 0 {
		return cmp.Compare(len(other.prerelease), len(v.prerelease))
	}
	for i := range min(len(v.prerelease), len(other.prerelease)) {
		if c := comparePrerelease(v.prerelease[i], other.prerelease[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(v.prerelease), len(other.prerelease))
}

// comparePrerelease follows SemVer: numbers are compared as numbers and come
// before text.
func comparePrerelease(a, b string) int {
	x, errX := strconv.ParseUint(a, 10, 64)
	y, errY := strconv.ParseUint(b, 10, 64)
	switch {
	case errX == nil && errY == nil:
		return cmp.Compare(x, y)
	case errX == nil:
		return -1
	case errY == nil:
		return 1
	default:
		return strings.Compare(a, b)
	}
}
