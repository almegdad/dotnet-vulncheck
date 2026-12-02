package main

import (
	"encoding/json"
	"io"
	"iter"
	"os"
	"strings"
)

// Report is the JSON written by "dotnet list package --vulnerable
// --include-transitive --format json --output-version 1", extended with
// dependency paths for vulnerable transitive packages.
type Report struct {
	Version    int             `json:"version"`
	Parameters string          `json:"parameters"`
	Problems   json.RawMessage `json:"problems,omitempty"`
	Sources    []string        `json:"sources"`
	Projects   []Project       `json:"projects"`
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
}

type Vulnerability struct {
	Severity    string `json:"severity"`
	AdvisoryURL string `json:"advisoryurl"`
}

// vulnerablePackage is one vulnerable package of one project and framework.
type vulnerablePackage struct {
	Project    *Project
	Framework  string
	Package    *Package
	Transitive bool
}

// vulnerablePackages yields every vulnerable package in report order, top-level
// packages before transitive ones within each project and framework.
func (r *Report) vulnerablePackages() iter.Seq[vulnerablePackage] {
	return func(yield func(vulnerablePackage) bool) {
		for i := range r.Projects {
			project := &r.Projects[i]
			for j := range project.Frameworks {
				framework := &project.Frameworks[j]
				for k := range framework.TopLevelPackages {
					pkg := &framework.TopLevelPackages[k]
					if len(pkg.Vulnerabilities) > 0 && !yield(vulnerablePackage{project, framework.Framework, pkg, false}) {
						return
					}
				}
				for k := range framework.TransitivePackages {
					pkg := &framework.TransitivePackages[k]
					if len(pkg.Vulnerabilities) > 0 && !yield(vulnerablePackage{project, framework.Framework, pkg, true}) {
						return
					}
				}
			}
		}
	}
}

func (r *Report) highestSeverity() severity {
	highest := severityNone
	for v := range r.vulnerablePackages() {
		highest = max(highest, v.Package.highestSeverity())
	}
	return highest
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

func (p *Package) highestSeverity() severity {
	highest := severityNone
	for _, v := range p.Vulnerabilities {
		highest = max(highest, severityOf(v.Severity))
	}
	return highest
}

func writeReport(r *Report, path string, stdout io.Writer) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if path == "" {
		_, err = stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o644)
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
