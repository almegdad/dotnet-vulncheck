package main

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// printSummary writes a short, human-readable list of vulnerable packages and
// what brings each one in. With color, only the severity is colored.
func printSummary(w io.Writer, r *Report, color bool) {
	count := 0
	for range r.vulnerablePackages() {
		count++
	}
	if count == 0 {
		fmt.Fprintln(w, "no vulnerable packages found")
		return
	}

	fmt.Fprintf(w, "\n%d vulnerable package(s):\n", count)
	current := ""
	for v := range r.vulnerablePackages() {
		if header := fmt.Sprintf("%s [%s]", filepath.Base(v.Project.Path), v.Framework); header != current {
			fmt.Fprintf(w, "  %s\n", header)
			current = header
		}
		fmt.Fprintf(w, "    %s %s (%s): %s\n", v.Package.ID, v.Package.ResolvedVersion, severityText(v.Package.highestSeverity(), color), origin(v))
	}

	// The hint is only useful when it is shorter than the list above.
	if causes := rootCauses(r); len(causes) > 0 && len(causes) < count {
		fmt.Fprintf(w, "\nStart with these %d package(s):\n", len(causes))
		for _, c := range causes {
			fmt.Fprintf(w, "  %s\n", c.describe(color))
		}
	}
}

// printVerdict says why --fail-on made the command pass or fail, so that a CI log
// explains the exit code.
func printVerdict(w io.Writer, highest, failOn severity) {
	option := "--fail-on " + strings.ToLower(failOn.String())
	if highest >= failOn {
		fmt.Fprintf(w, "\nfailed: found %s vulnerabilities (%s)\n", highest, option)
	} else {
		fmt.Fprintf(w, "\npassed: nothing at or above %s (%s)\n", failOn, option)
	}
}

func origin(v vulnerablePackage) string {
	switch {
	case !v.Transitive:
		return "direct dependency"
	case len(v.Package.TopLevelDependency) == 0:
		return "brought in by: unknown (see warnings)"
	default:
		return "brought in by " + strings.Join(v.Package.TopLevelDependency, ", ")
	}
}

// rootCause is a package that brings in vulnerable packages, is vulnerable
// itself, or both.
type rootCause struct {
	name     string          // "Name/Version"
	severity severity        // of the package itself; none when it is not vulnerable
	bringsIn map[string]bool // vulnerable packages, counted once for all projects
	worstIn  severity        // highest severity among bringsIn
}

// rootCauses groups the vulnerable packages by the packages that bring them in,
// worst severity first, then largest group. A package with several causes counts for each of them,
// because fixing only one is not enough.
func rootCauses(r *Report) []*rootCause {
	byName := map[string]*rootCause{}
	for v := range r.vulnerablePackages() {
		id := v.Package.ID + "/" + v.Package.ResolvedVersion
		roots := v.Package.rootPackages
		if !v.Transitive {
			roots = []string{id}
		}
		for _, root := range roots {
			key := strings.ToLower(root)
			c := byName[key]
			if c == nil {
				c = &rootCause{name: root, bringsIn: map[string]bool{}}
				byName[key] = c
			}
			if strings.EqualFold(root, id) {
				c.severity = v.Package.highestSeverity()
			} else {
				c.bringsIn[strings.ToLower(id)] = true
				c.worstIn = max(c.worstIn, v.Package.highestSeverity())
			}
		}
	}

	causes := slices.Collect(maps.Values(byName))
	slices.SortFunc(causes, func(a, b *rootCause) int {
		return cmp.Or(
			cmp.Compare(max(b.severity, b.worstIn), max(a.severity, a.worstIn)),
			cmp.Compare(b.size(), a.size()),
			cmp.Compare(b.severity, a.severity),
			cmp.Compare(a.name, b.name),
		)
	})
	return causes
}

func (c *rootCause) size() int {
	if c.severity != severityNone {
		return len(c.bringsIn) + 1
	}
	return len(c.bringsIn)
}

func (c *rootCause) describe(color bool) string {
	name := strings.Replace(c.name, "/", " ", 1)
	switch {
	case c.severity == severityNone:
		return fmt.Sprintf("%s: brings in %d vulnerable package(s), worst: %s", name, len(c.bringsIn), severityText(c.worstIn, color))
	case len(c.bringsIn) == 0:
		return fmt.Sprintf("%s (%s): vulnerable itself", name, severityText(c.severity, color))
	default:
		return fmt.Sprintf("%s (%s): vulnerable itself, and brings in %d more, worst: %s", name, severityText(c.severity, color), len(c.bringsIn), severityText(c.worstIn, color))
	}
}
