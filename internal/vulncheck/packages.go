package vulncheck

import (
	"cmp"
	"iter"
	"slices"
	"strings"
)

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

// key is the same for every spelling of the name, because NuGet ignores case.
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
		key := strings.ToLower(v.Package.name())
		p := byKey[key]
		if p == nil {
			p = &uniquePackage{id: v.Package.ID, version: v.Package.ResolvedVersion}
			byKey[key] = p
			unique = append(unique, p)
		}
		p.packages = append(p.packages, v.Package)
		roots := v.Package.rootPackages
		if !v.Transitive {
			roots = []string{v.Package.name()}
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

// countVulnerableProjects counts a project once, whatever the number of its frameworks.
func (r *Report) countVulnerableProjects() int {
	projects := map[*Project]bool{}
	for v := range r.vulnerablePackages() {
		projects[v.Project] = true
	}
	return len(projects)
}

func countPackages(packages iter.Seq[vulnerablePackage]) int {
	count := 0
	for range packages {
		count++
	}
	return count
}
