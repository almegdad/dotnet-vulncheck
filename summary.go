package main

import (
	"fmt"
	"io"
	"path/filepath"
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
