package main

import (
	"cmp"
	"fmt"
	"io"
	"iter"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// printSummary writes a short, human-readable list of vulnerable packages and
// what brings each one in. color is for
// terminals: it adds colors, bold titles and links.
func printSummary(w io.Writer, r *Report, color bool) {
	count := countPackages(r.vulnerablePackages())
	ignored := countPackages(r.ignoredPackages())
	switch {
	case count > 0:
		printTitle(w, fmt.Sprintf("Vulnerable packages (%d)", count), color)
		printPackages(w, r.vulnerablePackages(), func(v vulnerablePackage) string {
			return fmt.Sprintf("(%s): %s", severityLabel(v.Package.vulnerabilities(false), color), origin(v))
		})
	case ignored > 0:
		fmt.Fprintf(w, "no vulnerable packages found, except %d ignored\n", ignored)
	default:
		fmt.Fprintln(w, "no vulnerable packages found")
	}

	// Ignored findings are always listed, so that nothing is hidden.
	if ignored > 0 {
		printTitle(w, fmt.Sprintf("Ignored by NuGetAuditSuppress (%d)", ignored), color)
		printPackages(w, r.ignoredPackages(), func(v vulnerablePackage) string {
			return fmt.Sprintf("(%s): %s", severityLabel(v.Package.vulnerabilities(true), color), ignoredAdvisories(v.Package))
		})
	}

	// The hint is only useful when it is shorter than the list above.
	if causes := rootCauses(r); len(causes) > 0 && len(causes) < count {
		printTitle(w, fmt.Sprintf("Start with these packages (%d)", len(causes)), color)
		for _, c := range causes {
			fmt.Fprintf(w, "  %s\n", c.describe(color))
		}
	}
}

// printTitle writes a section title with a line under it. Outside a terminal the
// line is plain ASCII, which every log viewer and encoding shows correctly.
func printTitle(w io.Writer, title string, color bool) {
	line := "-"
	if color {
		line = "─"
	}
	fmt.Fprintf(w, "\n%s\n%s\n", boldText(title, color), dimText(strings.Repeat(line, len(title)), color))
}

func countPackages(packages iter.Seq[vulnerablePackage]) int {
	count := 0
	for range packages {
		count++
	}
	return count
}

// printPackages writes one line per package, grouped by project and framework.
func printPackages(w io.Writer, packages iter.Seq[vulnerablePackage], describe func(vulnerablePackage) string) {
	current := ""
	for v := range packages {
		if header := fmt.Sprintf("%s [%s]", filepath.Base(v.Project.Path), v.Framework); header != current {
			fmt.Fprintf(w, "  %s\n", header)
			current = header
		}
		fmt.Fprintf(w, "    %s %s %s\n", v.Package.ID, v.Package.ResolvedVersion, describe(v))
	}
}

// ignoredAdvisories returns the short names of the ignored advisories, such as
// "GHSA-7jgj-8wvc-jh57".
func ignoredAdvisories(p *Package) string {
	var names []string
	for _, v := range p.vulnerabilities(true) {
		names = append(names, path.Base(v.AdvisoryURL))
	}
	return strings.Join(names, ", ")
}

// printVerdict says why --fail-on made the command pass or fail, so that a CI log
// explains the exit code.
func printVerdict(w io.Writer, highest, failOn severity, ignored int, color bool) {
	var verdict string
	switch {
	case highest >= failOn:
		verdict = fmt.Sprintf("failed: found %s vulnerabilities", highest)
	case ignored > 0:
		verdict = fmt.Sprintf("passed: nothing at or above %s, %d ignored", failOn, ignored)
	default:
		verdict = fmt.Sprintf("passed: nothing at or above %s", failOn)
	}
	verdict += fmt.Sprintf(" (--fail-on %s)", strings.ToLower(failOn.String()))
	fmt.Fprintf(w, "\n%s\n", boldText(verdict, color))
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
	name     string              // "Name/Version"
	own      []Vulnerability     // of the package itself; empty when it is not vulnerable
	bringsIn map[string]severity // vulnerable packages, counted once for all projects
}

// rootCauses groups the vulnerable packages by the packages that bring them in,
// worst severity first, then largest group. A package with several causes counts
// for each of them, because fixing only one is not enough.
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
				c = &rootCause{name: root, bringsIn: map[string]severity{}}
				byName[key] = c
			}
			if strings.EqualFold(root, id) {
				c.own = append(c.own, v.Package.vulnerabilities(false)...)
			} else {
				idKey := strings.ToLower(id)
				c.bringsIn[idKey] = max(c.bringsIn[idKey], v.Package.highestSeverity())
			}
		}
	}

	causes := slices.Collect(maps.Values(byName))
	slices.SortFunc(causes, func(a, b *rootCause) int {
		return cmp.Or(
			cmp.Compare(b.worst(), a.worst()),
			cmp.Compare(b.size(), a.size()),
			cmp.Compare(highestOf(b.own), highestOf(a.own)),
			cmp.Compare(a.name, b.name),
		)
	})
	return causes
}

func (c *rootCause) worst() severity {
	worst := highestOf(c.own)
	for _, s := range c.bringsIn {
		worst = max(worst, s)
	}
	return worst
}

func (c *rootCause) size() int {
	if len(c.own) > 0 {
		return len(c.bringsIn) + 1
	}
	return len(c.bringsIn)
}

func (c *rootCause) describe(color bool) string {
	name := strings.Replace(c.name, "/", " ", 1)
	switch {
	case len(c.own) == 0:
		packages := "packages"
		if len(c.bringsIn) == 1 {
			packages = "package"
		}
		return fmt.Sprintf("%s: brings in %d vulnerable %s: %s", name, len(c.bringsIn), packages, c.severityCounts(color))
	case len(c.bringsIn) == 0:
		return fmt.Sprintf("%s (%s): vulnerable itself", name, severityLabel(c.own, color))
	default:
		return fmt.Sprintf("%s (%s): vulnerable itself, and brings in %d more: %s", name, severityLabel(c.own, color), len(c.bringsIn), c.severityCounts(color))
	}
}

// severityCounts describes the packages it brings in, such as "3 High, 1 Low". It
// has no advisory links: they belong to single packages, in the list above.
func (c *rootCause) severityCounts(color bool) string {
	counts := map[severity]int{}
	for _, s := range c.bringsIn {
		counts[s]++
	}
	var parts []string
	for s := severityCritical; s > severityNone; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], severityText(s, color)))
		}
	}
	return strings.Join(parts, ", ")
}

// maxAdvisoryLinks keeps the line of a package with many advisories short. All of
// them are in the JSON report.
const maxAdvisoryLinks = 3

// severityLabel returns the highest severity of one package and, in a terminal,
// links to its worst advisories: "High, advisory" or "High, advisory 1, advisory 2".
func severityLabel(vulnerabilities []Vulnerability, color bool) string {
	label := severityText(highestOf(vulnerabilities), color)
	if !color {
		return label // a word that cannot be clicked would not help
	}

	var links []string
	for _, v := range worstFirst(vulnerabilities) {
		if isSafeLink(v.AdvisoryURL) && !slices.Contains(links, v.AdvisoryURL) {
			links = append(links, v.AdvisoryURL)
		}
	}
	for i, address := range links[:min(len(links), maxAdvisoryLinks)] {
		text := "advisory"
		if len(links) > 1 {
			text = fmt.Sprintf("advisory %d", i+1)
		}
		label += ", " + linkText(text, address)
	}
	if more := len(links) - maxAdvisoryLinks; more > 0 {
		label += fmt.Sprintf(", +%d more", more)
	}
	return label
}

func worstFirst(vulnerabilities []Vulnerability) []Vulnerability {
	return slices.SortedStableFunc(slices.Values(vulnerabilities), func(a, b Vulnerability) int {
		return cmp.Compare(severityOf(b.Severity), severityOf(a.Severity))
	})
}
