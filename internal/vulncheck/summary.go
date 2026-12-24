package vulncheck

import (
	"cmp"
	"fmt"
	"io"
	"iter"
	"path/filepath"
	"slices"
	"strings"
)

// printSummary writes a short, human-readable list of the vulnerable packages, what
// brings each one in, and the versions that fix them. lookedUp is false when the user
// skipped the lookup of those versions. The style is for terminals, and also decides
// whether to add links.
func printSummary(w io.Writer, r *Report, lookedUp bool, style textStyle) {
	count := countPackages(r.vulnerablePackages())
	unique := r.uniquePackages()
	ignored := countPackages(r.ignoredPackages())
	switch {
	case count > 0:
		// Each package counts once, as in the other sections. The projects say why the
		// list can be longer.
		projects := "1 project"
		if n := r.countVulnerableProjects(); n > 1 {
			projects = fmt.Sprintf("%d projects", n)
		}
		printTitle(w, fmt.Sprintf("Vulnerable packages (%d in %s)", len(unique), projects), style)
		printPackages(w, r.vulnerablePackages(), (*Package).highestSeverity, true, style, func(v vulnerablePackage) string {
			// The links to the advisories are in the table of fixed versions.
			return fmt.Sprintf("(%s): %s", style.severity(v.Package.highestSeverity()), origin(v, style))
		})
	case ignored > 0:
		fmt.Fprintf(w, "no vulnerable packages found, except %d ignored\n", ignored)
	default:
		fmt.Fprintln(w, "no vulnerable packages found")
	}

	// Ignored findings are always listed, so that nothing is hidden.
	if ignored > 0 {
		printTitle(w, fmt.Sprintf("Ignored by NuGetAuditSuppress (%d)", ignored), style)
		printPackages(w, r.ignoredPackages(), (*Package).highestIgnoredSeverity, false, style, func(v vulnerablePackage) string {
			return fmt.Sprintf("(%s): %s", severityLabel(v.Package.vulnerabilities(true), style), ignoredAdvisories(v.Package))
		})
	}

	if count > 0 {
		printFixes(w, unique, lookedUp, style)
	}

	// The section is only useful when it is shorter than the list above.
	if causes := rootCauses(r); len(causes) < count {
		printCauses(w, causes, len(unique), style)
	}
}

// printFixes writes a table of the versions that fix each package. "none yet" and
// "unknown" are different: unknown means that the lookup failed. Without a lookup, the
// table still has every package once, with links to its advisories.
func printFixes(w io.Writer, packages []*uniquePackage, lookedUp bool, style textStyle) {
	fixText := (*uniquePackage).fixText
	if !lookedUp {
		fixText = func(*uniquePackage) (string, bool) { return "-", false }
	}

	const nameTitle, versionTitle, fixTitle = "Package", "Version", "Fixed in"
	nameWidth, versionWidth, fixWidth, known := len(nameTitle), len(versionTitle), len(fixTitle), 0
	for _, p := range packages {
		fix, ok := fixText(p)
		if ok {
			known++
		}
		nameWidth = max(nameWidth, len(p.id))
		versionWidth = max(versionWidth, len(p.version))
		fixWidth = max(fixWidth, len(fix))
	}

	title := fmt.Sprintf("Fixed versions (%d)", known)
	switch {
	case !lookedUp:
		title = "Fixed versions (not looked up)"
	case known < len(packages):
		title = fmt.Sprintf("Fixed versions (%d of %d)", known, len(packages))
	}
	printTitle(w, title, style)
	fmt.Fprintf(w, "  %s\n", style.dim(fmt.Sprintf("%-*s  Dependency  %-*s  %-*s  Severity", nameWidth, nameTitle, versionWidth, versionTitle, fixWidth, fixTitle)))
	for _, p := range packages {
		fix, ok := fixText(p)
		fixed := fix
		if ok {
			fixed = style.green(fix)
		}
		// Padded separately, because color codes would count as characters.
		padding := strings.Repeat(" ", fixWidth-len(fix))
		fmt.Fprintf(w, "  %-*s  %-10s  %-*s  %s%s  %s\n", nameWidth, p.id, p.dependency(), versionWidth, p.version, fixed, padding, severityLabel(p.vulnerabilities, style))
	}
}

// printTitle writes a section title with a line under it. Outside a terminal the
// line is plain ASCII, which every log viewer and encoding shows correctly.
func printTitle(w io.Writer, title string, style textStyle) {
	line := "-"
	if style {
		line = "─"
	}
	fmt.Fprintf(w, "\n%s\n%s\n", style.bold(title), style.dim(strings.Repeat(line, len(title))))
}

// printPackages writes one line per package, grouped by project and framework, with
// the projects in alphabetical order. Each group has the worst severity first, then
// direct dependencies, then report order. With counts, its title says how many
// packages are direct and transitive.
func printPackages(w io.Writer, packages iter.Seq[vulnerablePackage], worst func(*Package) severity, counts bool, style textStyle, describe func(vulnerablePackage) string) {
	type group struct {
		project   *Project
		framework string
	}
	var order []group
	byGroup := map[group][]vulnerablePackage{}
	for v := range packages {
		g := group{v.Project, v.Framework}
		if byGroup[g] == nil {
			order = append(order, g)
		}
		byGroup[g] = append(byGroup[g], v)
	}

	// Stable, so that the frameworks of a project keep their order.
	slices.SortStableFunc(order, func(a, b group) int {
		return cmp.Or(
			cmp.Compare(strings.ToLower(filepath.Base(a.project.Path)), strings.ToLower(filepath.Base(b.project.Path))),
			cmp.Compare(a.project.Path, b.project.Path),
		)
	})

	for i, g := range order {
		if i > 0 {
			fmt.Fprintln(w)
		}
		title := style.bold(printable(fmt.Sprintf("%s [%s]", filepath.Base(g.project.Path), g.framework)))
		if counts {
			title += " " + style.dim("("+dependencyCounts(byGroup[g])+")")
		}
		fmt.Fprintf(w, "  %s:\n", title)
		// Stable, and direct dependencies already come first in the report.
		slices.SortStableFunc(byGroup[g], func(a, b vulnerablePackage) int {
			return cmp.Compare(worst(b.Package), worst(a.Package))
		})
		for _, v := range byGroup[g] {
			fmt.Fprintf(w, "    - %s %s %s\n", v.Package.ID, v.Package.ResolvedVersion, describe(v))
		}
	}
}

// dependencyCounts returns, for example, "2 direct, 5 transitive".
func dependencyCounts(packages []vulnerablePackage) string {
	direct := 0
	for _, v := range packages {
		if !v.Transitive {
			direct++
		}
	}
	var parts []string
	if direct > 0 {
		parts = append(parts, fmt.Sprintf("%d direct", direct))
	}
	if transitive := len(packages) - direct; transitive > 0 {
		parts = append(parts, fmt.Sprintf("%d transitive", transitive))
	}
	return strings.Join(parts, ", ")
}

// ignoredAdvisories returns the short names of the ignored advisories, such as
// "GHSA-7jgj-8wvc-jh57".
func ignoredAdvisories(p *Package) string {
	var names []string
	for _, v := range p.vulnerabilities(true) {
		names = append(names, advisoryID(v.AdvisoryURL))
	}
	return printable(strings.Join(names, ", "))
}

// printVerdict says why --fail-on made the command pass or fail, so that a CI log
// explains the exit code.
func printVerdict(w io.Writer, highest, failOn severity, ignored int, style textStyle) {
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
	fmt.Fprintf(w, "\n%s\n", style.bold(verdict))
}

func origin(v vulnerablePackage, style textStyle) string {
	switch {
	case !v.Transitive:
		return "direct dependency"
	case len(v.Package.broughtInBy) == 0:
		return "brought in by: unknown (see warnings)"
	default:
		return style.dim("brought in by") + " " + printable(strings.Join(v.Package.broughtInBy, ", "))
	}
}

// maxAdvisoryLinks keeps the line of a package with many advisories short. All of
// them are in the JSON report.
const maxAdvisoryLinks = 3

// severityLabel returns the highest severity of one package and, in a terminal,
// links to its worst advisories: "High, advisory" or "High, advisory 1, advisory 2".
func severityLabel(vulnerabilities []Vulnerability, style textStyle) string {
	label := style.severity(highestOf(vulnerabilities))
	if !style {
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
