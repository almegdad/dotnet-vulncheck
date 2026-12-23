package main

import (
	"strings"
	"testing"
)

func TestSummaryShowsWhatBringsEachPackageIn(t *testing.T) {
	report, assets := loadFixtures(t)
	if err := annotate(&report.Projects[0], assets, 5, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	printSummary(&out, report, false)
	want := "\n2 vulnerable package(s):\n" +
		"  App.csproj [net8.0-windows]\n" +
		"    Direct.Vuln 1.0.0 (High): direct dependency\n" +
		"    Deep.Vuln 2.1.0 (Moderate): brought in by Wrapper/3.0.0\n"
	if out.String() != want {
		t.Errorf("summary =\n%s\nwant\n%s", out.String(), want)
	}
}

func TestSummaryUnknownOrigin(t *testing.T) {
	report, _ := loadFixtures(t) // not annotated, as when the assets file could not be read

	var out strings.Builder
	printSummary(&out, report, false)
	if want := "Deep.Vuln 2.1.0 (Moderate): brought in by: unknown (see warnings)"; !strings.Contains(out.String(), want) {
		t.Errorf("summary is missing %q:\n%s", want, out.String())
	}
}

func TestSummaryNoVulnerablePackages(t *testing.T) {
	var out strings.Builder
	printSummary(&out, &Report{Projects: []Project{{Path: "C:/repo/Clean/Clean.csproj"}}}, false)
	if got, want := out.String(), "no vulnerable packages found\n"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
}

func TestSummaryStartsWithRootCauses(t *testing.T) {
	vulnerable := func(id, severity string, roots ...string) Package {
		return Package{ID: id, ResolvedVersion: "1.0.0", Vulnerabilities: []Vulnerability{{Severity: severity}}, rootPackages: roots}
	}
	report := &Report{Projects: []Project{
		{Path: "App.csproj", Frameworks: []Framework{{Framework: "net8.0", TransitivePackages: []Package{
			vulnerable("Mail", "Moderate", "Mail/1.0.0"), // referenced by Lib, a project
			vulnerable("Mime", "High", "Mail/1.0.0"),
			vulnerable("Json", "High", "Mail/1.0.0", "Log/2.0.0"), // two causes
		}}}},
		{Path: "Lib.csproj", Frameworks: []Framework{{Framework: "net8.0",
			TopLevelPackages: []Package{vulnerable("mail", "Moderate"), vulnerable("Mapper", "High")},
			TransitivePackages: []Package{
				vulnerable("Mime", "High", "Mail/1.0.0"), // counted once for both projects
			},
		}}},
	}}

	var out strings.Builder
	printSummary(&out, report, false)
	want := "\nStart with these 3 package(s):\n" +
		"  Mail 1.0.0 (Moderate): vulnerable itself, and brings in 2 more\n" +
		"  Mapper 1.0.0 (High): vulnerable itself\n" +
		"  Log 2.0.0: brings in 1 vulnerable package(s)\n"
	if !strings.HasSuffix(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to end with\n%s", out.String(), want)
	}
}
