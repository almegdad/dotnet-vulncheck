package vulncheck

import (
	"strings"
	"testing"
)

func TestVulnerablePackagesListsTopLevelBeforeTransitive(t *testing.T) {
	report, _ := loadFixtures(t)

	var got []string
	for v := range report.vulnerablePackages() {
		got = append(got, v.Package.ID)
		if want := v.Package.ID == "Deep.Vuln"; v.Transitive != want {
			t.Errorf("%s: Transitive = %v, want %v", v.Package.ID, v.Transitive, want)
		}
	}
	if want := "Direct.Vuln,Deep.Vuln"; strings.Join(got, ",") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

func TestDependencyKind(t *testing.T) {
	vulnerable := func(id string, roots ...string) Package {
		return Package{ID: id, ResolvedVersion: "1.0.0", Vulnerabilities: []Vulnerability{{Severity: "High"}}, rootPackages: roots}
	}
	report := &Report{Projects: []Project{
		{Path: "Lib.csproj", Frameworks: []Framework{{TopLevelPackages: []Package{vulnerable("Direct"), vulnerable("Both")}}}},
		{Path: "App.csproj", Frameworks: []Framework{{TransitivePackages: []Package{
			vulnerable("direct", "Direct/1.0.0"), // only through Lib, a project
			vulnerable("Both", "Top/1.0.0"),
			vulnerable("Transitive", "Top/1.0.0"),
		}}}},
	}}
	for _, p := range report.uniquePackages() {
		if got := p.dependency(); got != strings.ToLower(p.id) {
			t.Errorf("%s: dependency = %q", p.id, got)
		}
	}
}

func TestCountVulnerableProjects(t *testing.T) {
	vulnerable := Framework{TopLevelPackages: []Package{{ID: "A", ResolvedVersion: "1.0.0", Vulnerabilities: []Vulnerability{{Severity: "High"}}}}}
	report := &Report{Projects: []Project{
		{Path: "Two.csproj", Frameworks: []Framework{vulnerable, vulnerable}},
		{Path: "Clean.csproj"},
	}}
	if got := report.countVulnerableProjects(); got != 1 {
		t.Errorf("got %d projects, want 1: frameworks and clean projects do not count", got)
	}
}
