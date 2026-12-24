package vulncheck

import (
	"cmp"
	"encoding/json"
	"iter"
	"net/url"
	"os"
	"slices"
	"strings"
)

// Report is the JSON written by "dotnet list package --vulnerable
// --include-transitive --format json --output-version 1", extended with
// dependency paths for vulnerable transitive packages.
type Report struct {
	Version    int       `json:"version"`
	Parameters string    `json:"parameters"`
	Problems   []Problem `json:"problems,omitempty"`
	Sources    []string  `json:"sources"`
	Projects   []Project `json:"projects"`
}

// Problem is something dotnet could not do, for one project or for the whole input.
type Problem struct {
	Project string `json:"project,omitempty"`
	Level   string `json:"level"` // "error" or "warning"
	Text    string `json:"text"`
}

type Project struct {
	Path       string      `json:"path"`
	Frameworks []Framework `json:"frameworks,omitempty"`

	// Error is added when the dependency paths of this project could not be computed.
	Error string `json:"error,omitempty"`
}

type Framework struct {
	Framework          string    `json:"framework"`
	TopLevelPackages   []Package `json:"topLevelPackages,omitempty"`
	TransitivePackages []Package `json:"transitivePackages,omitempty"`
}

type Package struct {
	ID               string          `json:"id"`
	RequestedVersion string          `json:"requestedVersion,omitempty"`
	ResolvedVersion  string          `json:"resolvedVersion"`
	Vulnerabilities  []Vulnerability `json:"vulnerabilities,omitempty"`

	// Added for vulnerable transitive packages. TopLevelDependency lists the
	// project's direct dependencies ("Name/Version") that bring this package in;
	// these are what to upgrade. DependencyGraph lists paths from each of them
	// down to this package.
	TopLevelDependency []string   `json:"topLevelDependency,omitempty"`
	DependencyGraph    [][]string `json:"dependencyGraph,omitempty"`

	// FixedVersion is added unless --no-fixes is given: the closest later version that none of
	// the vulnerabilities affect, or "" when there is none yet. It is left out when
	// the lookup failed.
	FixedVersion *string `json:"fixedVersion,omitempty"`

	// Used by the summary only: see graph.rootPackages, and TopLevelDependency with
	// "(project)" instead of the version of a project reference.
	rootPackages []string
	broughtInBy  []string
}

type Vulnerability struct {
	Severity    string `json:"severity"`
	AdvisoryURL string `json:"advisoryurl"`

	// Ignored is added for advisories the project lists in NuGetAuditSuppress.
	Ignored bool `json:"ignored,omitempty"`
}

// vulnerablePackage is one vulnerable package of one project and framework.
type vulnerablePackage struct {
	Project    *Project
	Framework  string
	Package    *Package
	Transitive bool
}

// vulnerablePackages yields every package with a vulnerability that is not ignored.
func (r *Report) vulnerablePackages() iter.Seq[vulnerablePackage] {
	return r.packages(func(p *Package) bool { return p.highestSeverity() != severityNone })
}

// uniquePackage is one version of a vulnerable package, wherever it is used.
type uniquePackage struct {
	id, version     string
	vulnerabilities []Vulnerability // not ignored, from all projects, without duplicates
	packages        []*Package

	// roots are the packages through which it enters the solution, as "Name/Version".
	// It is one of them itself when one of the projects references it.
	roots []string
}

func (p *uniquePackage) key() string { return strings.ToLower(p.id + "/" + p.version) }

// dependency returns "direct" when a project references the package, "transitive"
// when only other packages bring it in, and "both" when both are true. Project
// references do not count as bringing it in.
func (p *uniquePackage) dependency() string {
	direct := slices.ContainsFunc(p.roots, func(root string) bool { return strings.EqualFold(root, p.key()) })
	switch {
	case !direct:
		return "transitive"
	case len(p.roots) > 1:
		return "both"
	default:
		return "direct"
	}
}

// uniquePackages returns each vulnerable package once, worst severity first, then
// by name.
func (r *Report) uniquePackages() []*uniquePackage {
	byKey := map[string]*uniquePackage{}
	var unique []*uniquePackage
	for v := range r.vulnerablePackages() {
		key := v.Package.key()
		p := byKey[key]
		if p == nil {
			p = &uniquePackage{id: v.Package.ID, version: v.Package.ResolvedVersion}
			byKey[key] = p
			unique = append(unique, p)
		}
		p.packages = append(p.packages, v.Package)
		roots := v.Package.rootPackages
		if !v.Transitive {
			roots = []string{v.Package.ID + "/" + v.Package.ResolvedVersion}
		}
		for _, root := range roots {
			if !slices.ContainsFunc(p.roots, func(known string) bool { return strings.EqualFold(known, root) }) {
				p.roots = append(p.roots, root)
			}
		}
		for _, found := range v.Package.vulnerabilities(false) {
			if !slices.Contains(p.vulnerabilities, found) {
				p.vulnerabilities = append(p.vulnerabilities, found)
			}
		}
	}
	slices.SortStableFunc(unique, func(a, b *uniquePackage) int {
		return cmp.Or(
			cmp.Compare(highestOf(b.vulnerabilities), highestOf(a.vulnerabilities)),
			cmp.Compare(strings.ToLower(a.id), strings.ToLower(b.id)),
		)
	})
	return unique
}

// key identifies a package version; NuGet names are case-insensitive.
func (p *Package) key() string { return strings.ToLower(p.ID + "/" + p.ResolvedVersion) }

// ignoredPackages yields every package with an ignored vulnerability. A package
// that also has other vulnerabilities is in vulnerablePackages too.
func (r *Report) ignoredPackages() iter.Seq[vulnerablePackage] {
	return r.packages(func(p *Package) bool { return p.highestIgnoredSeverity() != severityNone })
}

// packages yields the matching packages in report order, top-level packages
// before transitive ones within each project and framework.
func (r *Report) packages(match func(*Package) bool) iter.Seq[vulnerablePackage] {
	return func(yield func(vulnerablePackage) bool) {
		for i := range r.Projects {
			project := &r.Projects[i]
			for j := range project.Frameworks {
				framework := &project.Frameworks[j]
				for k := range framework.TopLevelPackages {
					pkg := &framework.TopLevelPackages[k]
					if match(pkg) && !yield(vulnerablePackage{project, framework.Framework, pkg, false}) {
						return
					}
				}
				for k := range framework.TransitivePackages {
					pkg := &framework.TransitivePackages[k]
					if match(pkg) && !yield(vulnerablePackage{project, framework.Framework, pkg, true}) {
						return
					}
				}
			}
		}
	}
}

// errorProblems returns the texts of the problems that are errors.
func (r *Report) errorProblems() []string {
	var texts []string
	for _, p := range r.Problems {
		if strings.EqualFold(p.Level, "error") {
			texts = append(texts, p.Text)
		}
	}
	return texts
}

// checkedNuGetOrg reports whether nuget.org was one of the sources. dotnet says
// nothing when a source has no vulnerability data, so without nuget.org an empty
// result does not show that the packages are safe.
func (r *Report) checkedNuGetOrg() bool {
	for _, source := range r.Sources {
		if u, err := url.Parse(source); err == nil && strings.EqualFold(u.Hostname(), "api.nuget.org") {
			return true
		}
	}
	return false
}

func (r *Report) highestSeverity() severity {
	highest := severityNone
	for v := range r.vulnerablePackages() {
		highest = max(highest, v.Package.highestSeverity())
	}
	return highest
}

// ignore marks the vulnerabilities whose advisory URL is in suppressed. URLs must
// match exactly, as they do for NuGet Audit.
func (p *Project) ignore(suppressed []string) {
	for _, framework := range p.Frameworks {
		for _, packages := range [][]Package{framework.TopLevelPackages, framework.TransitivePackages} {
			for _, pkg := range packages {
				for i := range pkg.Vulnerabilities {
					v := &pkg.Vulnerabilities[i]
					v.Ignored = slices.Contains(suppressed, v.AdvisoryURL)
				}
			}
		}
	}
}

func (p *Project) hasVulnerabilities() bool {
	for _, framework := range p.Frameworks {
		for _, pkg := range framework.TopLevelPackages {
			if len(pkg.Vulnerabilities) > 0 {
				return true
			}
		}
	}
	return p.hasVulnerableTransitivePackages()
}

func (p *Project) hasVulnerableTransitivePackages() bool {
	for _, framework := range p.Frameworks {
		for _, pkg := range framework.TransitivePackages {
			if len(pkg.Vulnerabilities) > 0 {
				return true
			}
		}
	}
	return false
}

// vulnerabilities returns either the ignored vulnerabilities or the others.
func (p *Package) vulnerabilities(ignored bool) []Vulnerability {
	var found []Vulnerability
	for _, v := range p.Vulnerabilities {
		if v.Ignored == ignored {
			found = append(found, v)
		}
	}
	return found
}

// highestSeverity leaves out ignored vulnerabilities; it is none when all are ignored.
func (p *Package) highestSeverity() severity { return highestOf(p.vulnerabilities(false)) }

func (p *Package) highestIgnoredSeverity() severity { return highestOf(p.vulnerabilities(true)) }

func highestOf(vulnerabilities []Vulnerability) severity {
	highest := severityNone
	for _, v := range vulnerabilities {
		highest = max(highest, severityOf(v.Severity))
	}
	return highest
}

func writeReport(r *Report, path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// severity orders NuGet advisory severities so they can be compared with --fail-on.
type severity int

const (
	severityNone severity = iota
	severityLow
	severityModerate
	severityHigh
	severityCritical
)

var severityNames = map[string]severity{
	"none":     severityNone,
	"low":      severityLow,
	"moderate": severityModerate,
	"high":     severityHigh,
	"critical": severityCritical,
}

func (s severity) String() string {
	for name, value := range severityNames {
		if value == s {
			return strings.ToUpper(name[:1]) + name[1:]
		}
	}
	return "Unknown"
}

func parseSeverity(s string) (severity, bool) {
	value, ok := severityNames[strings.ToLower(strings.TrimSpace(s))]
	return value, ok
}

// severityOf converts an advisory severity from dotnet output. Unknown values
// count as critical so that a --fail-on gate fails closed rather than open.
func severityOf(s string) severity {
	if value, ok := parseSeverity(s); ok && value != severityNone {
		return value
	}
	return severityCritical
}
