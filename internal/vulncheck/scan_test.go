package vulncheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The fixtures below are shared by the scan, assets, report and summary tests.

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

func TestTrusted(t *testing.T) {
	found, _ := loadFixtures(t)
	found.Sources = []string{"https://pkgs.example.com/v3/index.json"}
	tests := []struct {
		name   string
		report *Report
		want   bool
	}{
		{"nothing found on nuget.org", &Report{Sources: []string{nugetOrgURL}}, true},
		{"nothing found elsewhere", &Report{Sources: []string{"https://pkgs.example.com/v3/index.json"}}, false},
		{"findings count from any source", found, true},
	}
	for _, tt := range tests {
		report, err := trusted(tt.report, nil)
		if (report != nil) != tt.want || (err == nil) != tt.want {
			t.Errorf("%s: report = %v, error = %v; want trusted: %v", tt.name, report != nil, err, tt.want)
		}
	}
}
