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
