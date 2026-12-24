package vulncheck

import (
	"cmp"
	"fmt"
	"io"
	"iter"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// printSummary writes a short, human-readable list of vulnerable packages and
// what brings each one in, and with showFixes the versions that fix them. color is
// for terminals: it adds colors, bold titles, links.
func printSummary(w io.Writer, r *Report, showFixes, color bool) {
	count := countPackages(r.vulnerablePackages())
	unique := r.uniquePackages()
	ignored := countPackages(r.ignoredPackages())
	switch {
	case count > 0:
		title := fmt.Sprintf("Vulnerable packages (%d)", count)
		if len(unique) < count {
			title = fmt.Sprintf("Vulnerable packages (%d unique, %d in total)", len(unique), count)
		}
		printTitle(w, title, color)
		printPackages(w, r.vulnerablePackages(), (*Package).highestSeverity, true, color, func(v vulnerablePackage) string {
			return fmt.Sprintf("(%s): %s", severityLabel(v.Package.vulnerabilities(false), color), origin(v, color))
		})
	case ignored > 0:
		fmt.Fprintf(w, "no vulnerable packages found, except %d ignored\n", ignored)
	default:
		fmt.Fprintln(w, "no vulnerable packages found")
	}

	// Ignored findings are always listed, so that nothing is hidden.
	if ignored > 0 {
		printTitle(w, fmt.Sprintf("Ignored by NuGetAuditSuppress (%d)", ignored), color)
		printPackages(w, r.ignoredPackages(), (*Package).highestIgnoredSeverity, false, color, func(v vulnerablePackage) string {
			return fmt.Sprintf("(%s): %s", severityLabel(v.Package.vulnerabilities(true), color), ignoredAdvisories(v.Package))
		})
	}

	if showFixes && count > 0 {
		printFixes(w, unique, color)
	}

	// The section is only useful when it is shorter than the list above.
	if causes := rootCauses(r); len(causes) < count {
		printCauses(w, causes, color)
	}
}

// printFixes writes a table of the versions that fix each package. "none yet" and
// "unknown" are different: unknown means that the lookup failed.
func printFixes(w io.Writer, packages []*uniquePackage, color bool) {
	const nameTitle, versionTitle, fixTitle = "Package", "Version", "Fixed in"
	nameWidth, versionWidth, fixWidth, known := len(nameTitle), len(versionTitle), len(fixTitle), 0
	for _, p := range packages {
		fix, ok := p.fixText()
		if ok {
			known++
		}
		nameWidth = max(nameWidth, len(p.id))
		versionWidth = max(versionWidth, len(p.version))
		fixWidth = max(fixWidth, len(fix))
	}

	title := fmt.Sprintf("Fixed versions (%d)", known)
	if known < len(packages) {
		title = fmt.Sprintf("Fixed versions (%d of %d)", known, len(packages))
	}
	printTitle(w, title, color)
	fmt.Fprintf(w, "  %s\n", dimText(fmt.Sprintf("%-*s  Dependency  %-*s  %-*s  Severity", nameWidth, nameTitle, versionWidth, versionTitle, fixWidth, fixTitle), color))
	for _, p := range packages {
		fix, ok := p.fixText()
		// Padded first, because color codes would count as characters.
		padding := strings.Repeat(" ", fixWidth-len(fix))
		fmt.Fprintf(w, "  %-*s  %-10s  %-*s  %s%s  %s\n", nameWidth, p.id, p.dependency(), versionWidth, p.version, greenText(fix, color && ok), padding, severityLabel(p.vulnerabilities, color))
	}
}

// noFix is shown when an advisory has no fixed version.
const noFix = "none yet"

// fixText returns the version that fixes the package and true, or why there is none.
func (p *uniquePackage) fixText() (string, bool) {
	switch fixed := p.packages[0].FixedVersion; {
	case fixed == nil:
		return "unknown", false
	case *fixed == "":
		return noFix, false
	default:
		return *fixed, true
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

// printPackages writes one line per package, grouped by project and framework, with
// the projects in alphabetical order. Each group has the worst severity first, then
// direct dependencies, then report order. With counts, its title says how many
// packages are direct and transitive.
func printPackages(w io.Writer, packages iter.Seq[vulnerablePackage], worst func(*Package) severity, counts, color bool, describe func(vulnerablePackage) string) {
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
		title := boldText(fmt.Sprintf("%s [%s]", filepath.Base(g.project.Path), g.framework), color)
		if counts {
			title += " " + dimText("("+dependencyCounts(byGroup[g])+")", color)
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

func origin(v vulnerablePackage, color bool) string {
	switch {
	case !v.Transitive:
		return "direct dependency"
	case len(v.Package.broughtInBy) == 0:
		return "brought in by: unknown (see warnings)"
	default:
		return dimText("brought in by", color) + " " + strings.Join(v.Package.broughtInBy, ", ")
	}
}

// rootCause is a package that brings in vulnerable packages, is vulnerable
// itself, or both.
type rootCause struct {
	name     string                    // "Name/Version"
	own      *uniquePackage            // the package itself; nil when it is not vulnerable
	bringsIn map[string]*uniquePackage // other vulnerable packages, by key
}

// rootCauses groups the vulnerable packages by the packages that bring them in,
// worst severity first, then largest group. A package with several causes counts
// for each of them, because fixing only one is not enough.
func rootCauses(r *Report) []*rootCause {
	byName := map[string]*rootCause{}
	for _, p := range r.uniquePackages() {
		for _, root := range p.roots {
			key := strings.ToLower(root)
			c := byName[key]
			if c == nil {
				c = &rootCause{name: root, bringsIn: map[string]*uniquePackage{}}
				byName[key] = c
			}
			if key == p.key() {
				c.own = p
			} else {
				c.bringsIn[p.key()] = p
			}
		}
	}

	causes := slices.Collect(maps.Values(byName))
	slices.SortFunc(causes, func(a, b *rootCause) int {
		return cmp.Or(
			cmp.Compare(b.worst(), a.worst()),
			cmp.Compare(b.size(), a.size()),
			cmp.Compare(b.ownSeverity(), a.ownSeverity()),
			cmp.Compare(a.name, b.name),
		)
	})
	return causes
}

func (c *rootCause) ownSeverity() severity {
	if c.own == nil {
		return severityNone
	}
	return highestOf(c.own.vulnerabilities)
}

func (c *rootCause) worst() severity {
	worst := c.ownSeverity()
	for _, p := range c.bringsIn {
		worst = max(worst, highestOf(p.vulnerabilities))
	}
	return worst
}

func (c *rootCause) size() int {
	if c.own != nil {
		return len(c.bringsIn) + 1
	}
	return len(c.bringsIn)
}

// printCauses writes a numbered list of what to fix first, with the reason and the
// fix. The title counts only the vulnerable packages whose cause is known.
func printCauses(w io.Writer, causes []*rootCause, color bool) {
	if len(causes) == 0 {
		return // no path could be read
	}
	explained := map[string]bool{}
	for _, c := range causes {
		if c.own != nil {
			explained[c.own.key()] = true
		}
		for key := range c.bringsIn {
			explained[key] = true
		}
	}
	printTitle(w, fmt.Sprintf("Fix these first (%s, %s)", plural(len(causes), "cause"), plural(len(explained), "vulnerable package")), color)
	for i, c := range causes {
		if i > 0 {
			fmt.Fprintln(w)
		}
		number := fmt.Sprintf("%*d.", len(fmt.Sprint(len(causes))), i+1) // " 1." when there are 10 or more
		indent := strings.Repeat(" ", len(number))
		fmt.Fprintf(w, "  %s %s (%s)\n", number, boldText(strings.Replace(c.name, "/", " ", 1), color), severityText(c.worst(), color))
		fmt.Fprintf(w, "  %s %s %s\n", indent, dimText("Why:", color), c.why())
		fmt.Fprintf(w, "  %s %s %s\n", indent, dimText("Fix:", color), c.fix(color))
	}
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

func (c *rootCause) why() string {
	only := c.onlyBroughtIn()
	switch {
	case len(c.bringsIn) == 0:
		return "vulnerable itself"
	case c.own != nil && only != nil:
		return fmt.Sprintf("vulnerable itself, and brings in %s %s", only.id, only.version)
	case c.own != nil:
		return fmt.Sprintf("vulnerable itself, and brings in %d others", len(c.bringsIn))
	case only != nil:
		return fmt.Sprintf("brings in %s %s", only.id, only.version)
	default:
		return fmt.Sprintf("brings in %d vulnerable packages", len(c.bringsIn))
	}
}

// fix says what to do. A fixed version is about one package only, so whatever the
// package brings in has to be checked again after the upgrade.
func (c *rootCause) fix(color bool) string {
	const upgradeAndCheck = "upgrade it, then run this again"
	if c.own != nil {
		fixed, ok := c.own.fixText()
		switch {
		case ok && len(c.bringsIn) > 0:
			return fmt.Sprintf("upgrade to %s or later, then run this again", greenText(fixed, color))
		case ok:
			return fmt.Sprintf("upgrade to %s or later", greenText(fixed, color))
		case fixed == noFix:
			return "no fixed version yet, see the advisory for a workaround"
		default:
			return upgradeAndCheck
		}
	}

	if only := c.onlyBroughtIn(); only != nil {
		if fixed, ok := only.fixText(); ok {
			return fmt.Sprintf("upgrade it, or add %s %s yourself", only.id, greenText(fixed, color))
		}
		return upgradeAndCheck
	}
	for _, p := range c.bringsIn {
		if _, ok := p.fixText(); !ok {
			return upgradeAndCheck
		}
	}
	return "upgrade it, or add the fixed versions above yourself"
}

// onlyBroughtIn returns the package it brings in when there is exactly one.
func (c *rootCause) onlyBroughtIn() *uniquePackage {
	if len(c.bringsIn) == 1 {
		for _, p := range c.bringsIn {
			return p
		}
	}
	return nil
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
