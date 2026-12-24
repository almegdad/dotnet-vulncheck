package vulncheck

import (
	"os"
	"path/filepath"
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

func TestCheckedNuGetOrg(t *testing.T) {
	tests := []struct {
		sources []string
		want    bool
	}{
		{nil, false},
		{[]string{"C:/feed", "https://pkgs.example.com/api.nuget.org/v3/index.json"}, false},
		{[]string{"https://pkgs.example.com/v3/index.json", "https://API.nuget.org/v3/index.json"}, true},
	}
	for _, tt := range tests {
		if got := (&Report{Sources: tt.sources}).checkedNuGetOrg(); got != tt.want {
			t.Errorf("checkedNuGetOrg(%q) = %v, want %v", tt.sources, got, tt.want)
		}
	}
}

func TestSeverity(t *testing.T) {
	report, _ := loadFixtures(t)
	if got := report.highestSeverity(); got != severityHigh {
		t.Errorf("highestSeverity = %v, want High", got)
	}
	if got := severityOf("Something-New"); got != severityCritical {
		t.Errorf("unknown severity = %v, want Critical (fail closed)", got)
	}
	if _, ok := parseSeverity("severe"); ok {
		t.Error("parseSeverity accepted an invalid value")
	}
	if got, ok := parseSeverity(" HIGH "); !ok || got != severityHigh {
		t.Errorf("parseSeverity(HIGH) = %v, %v", got, ok)
	}
	if got := severityModerate.String(); got != "Moderate" {
		t.Errorf("String() = %q, want Moderate", got)
	}
}

func TestHasVulnerableTransitivePackages(t *testing.T) {
	report, _ := loadFixtures(t)
	if !report.Projects[0].hasVulnerableTransitivePackages() {
		t.Error("App should have vulnerable transitive packages")
	}
	if report.Projects[1].hasVulnerableTransitivePackages() {
		t.Error("Clean should not have vulnerable transitive packages")
	}
}

func TestReportKeepsDotnetFieldsAndAddsPaths(t *testing.T) {
	report, assets := loadFixtures(t)
	if err := annotate(&report.Projects[0], assets, 5, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "report.json")
	if err := writeReport(report, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"requestedVersion": "1.0.0"`,
		`"advisoryurl": "https://example/1"`, // vulnerabilities of top-level packages are kept
		`"topLevelDependency": [`,
		`"dependencyGraph": [`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("report is missing %s", want)
		}
	}
}
