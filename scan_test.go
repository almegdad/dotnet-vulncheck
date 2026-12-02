package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// listOutput is shaped like "dotnet list package --vulnerable --include-transitive --format json".
const listOutput = `{
  "version": 1,
  "parameters": "--vulnerable --include-transitive",
  "sources": ["https://api.nuget.org/v3/index.json"],
  "projects": [
	{
	  "path": "C:/repo/App/App.csproj",
	  "frameworks": [
		{
		  "framework": "net8.0-windows",
		  "topLevelPackages": [
			{
			  "id": "Direct.Vuln",
			  "requestedVersion": "1.0.0",
			  "resolvedVersion": "1.0.0",
			  "vulnerabilities": [{ "severity": "High", "advisoryurl": "https://example/1" }]
			}
		  ],
		  "transitivePackages": [
			{
			  "id": "Deep.Vuln",
			  "resolvedVersion": "2.1.0",
			  "vulnerabilities": [{ "severity": "Moderate", "advisoryurl": "https://example/2" }]
			}
		  ]
		}
	  ]
	},
	{ "path": "C:/repo/Clean/Clean.csproj", "frameworks": [] }
  ]
}`

// assetsJSON uses the full framework name as the key while dotnet reports the
// alias, and includes a runtime-specific target that must be ignored.
const assetsJSON = `{
  "version": 3,
  "targets": {
	"net8.0-windows7.0": {
	  "Direct.Vuln/1.0.0": { "type": "package" },
	  "Wrapper/3.0.0": { "type": "package", "dependencies": { "deep.vuln": "2.0.0" } },
	  "Deep.Vuln/2.1.0": { "type": "package" }
	},
	"net8.0-windows7.0/win-x64": {
	  "Wrapper/3.0.0": { "type": "package" }
	}
  },
  "projectFileDependencyGroups": {
	"net8.0-windows7.0": ["Direct.Vuln >= 1.0.0", "Wrapper >= 3.0.0"]
  },
  "project": {
	"frameworks": { "net8.0-windows7.0": { "targetAlias": "net8.0-windows" } }
  }
}`

func loadFixtures(t *testing.T) (*Report, *assetsFile) {
	t.Helper()
	var report Report
	if err := json.Unmarshal([]byte(listOutput), &report); err != nil {
		t.Fatalf("parsing list output: %v", err)
	}

	path := filepath.Join(t.TempDir(), "project.assets.json")
	if err := os.WriteFile(path, []byte(assetsJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	assets, err := readAssets(path)
	if err != nil {
		t.Fatalf("readAssets: %v", err)
	}
	return &report, assets
}

func TestAnnotateAddsWhyToVulnerableTransitivePackages(t *testing.T) {
	report, assets := loadFixtures(t)
	project := &report.Projects[0]

	var warnings []string
	logf := func(format string, a ...any) { warnings = append(warnings, format) }
	if err := annotate(project, assets, 5, logf); err != nil {
		t.Fatalf("annotate: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}

	deep := project.Frameworks[0].TransitivePackages[0]
	if want := []string{"Wrapper/3.0.0"}; !reflect.DeepEqual(deep.TopLevelDependency, want) {
		t.Errorf("TopLevelDependency = %v, want %v", deep.TopLevelDependency, want)
	}
	if want := [][]string{{"Wrapper/3.0.0", "Deep.Vuln/2.1.0"}}; !reflect.DeepEqual(deep.DependencyGraph, want) {
		t.Errorf("DependencyGraph = %v, want %v", deep.DependencyGraph, want)
	}

	direct := project.Frameworks[0].TopLevelPackages[0]
	if direct.TopLevelDependency != nil || direct.DependencyGraph != nil {
		t.Error("top-level packages must not be annotated")
	}
}

func TestAnnotateWarnsWhenPackageIsMissingFromAssets(t *testing.T) {
	report, assets := loadFixtures(t)
	project := &report.Projects[0]
	project.Frameworks[0].TransitivePackages[0].ID = "Not.Restored"

	var warnings []string
	logf := func(format string, a ...any) { warnings = append(warnings, format) }
	if err := annotate(project, assets, 5, logf); err != nil {
		t.Fatalf("annotate: %v", err)
	}
	if len(warnings) != 1 {
		t.Errorf("got %d warnings, want 1", len(warnings))
	}
}

func TestAnnotateReportsUnknownFrameworkAndContinues(t *testing.T) {
	report, assets := loadFixtures(t)
	project := &report.Projects[0]
	unknown := project.Frameworks[0]
	unknown.Framework = "net6.0"
	project.Frameworks = append([]Framework{unknown}, project.Frameworks...)

	if err := annotate(project, assets, 5, func(string, ...any) {}); err == nil {
		t.Error("expected an error for a framework missing from the assets file")
	}
	if project.Frameworks[1].TransitivePackages[0].TopLevelDependency == nil {
		t.Error("frameworks after the failing one must still be annotated")
	}
}

func TestReportKeepsDotnetFieldsAndAddsPaths(t *testing.T) {
	report, assets := loadFixtures(t)
	if err := annotate(&report.Projects[0], assets, 5, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	if err := writeReport(report, "", &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"requestedVersion": "1.0.0"`,
		`"advisoryurl": "https://example/1"`, // vulnerabilities of top-level packages are kept
		`"topLevelDependency": [`,
		`"dependencyGraph": [`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report is missing %s", want)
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
