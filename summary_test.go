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
		"  Mail 1.0.0 (Moderate): vulnerable itself, and brings in 2 more, worst: High\n" +
		"  Mapper 1.0.0 (High): vulnerable itself\n" +
		"  Log 2.0.0: brings in 1 vulnerable package(s), worst: High\n"
	if !strings.HasSuffix(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to end with\n%s", out.String(), want)
	}
}

func TestVerdict(t *testing.T) {
	tests := []struct {
		highest, failOn severity
		want            string
	}{
		{severityHigh, severityHigh, "\nfailed: found High vulnerabilities (--fail-on high)\n"},
		{severityCritical, severityModerate, "\nfailed: found Critical vulnerabilities (--fail-on moderate)\n"},
		{severityModerate, severityHigh, "\npassed: nothing at or above High (--fail-on high)\n"},
		{severityNone, severityLow, "\npassed: nothing at or above Low (--fail-on low)\n"},
	}
	for _, tt := range tests {
		var out strings.Builder
		printVerdict(&out, tt.highest, tt.failOn)
		if out.String() != tt.want {
			t.Errorf("printVerdict(%v, %v) = %q, want %q", tt.highest, tt.failOn, out.String(), tt.want)
		}
	}
}

func TestRootCausesWorstSeverityFirst(t *testing.T) {
	vulnerable := func(id, severity string, roots ...string) Package {
		return Package{ID: id, ResolvedVersion: "1", Vulnerabilities: []Vulnerability{{Severity: severity}}, rootPackages: roots}
	}
	report := &Report{Projects: []Project{{Path: "App.csproj", Frameworks: []Framework{{
		TopLevelPackages: []Package{vulnerable("OneHigh", "High"), vulnerable("OneCritical", "Critical")},
		TransitivePackages: []Package{
			vulnerable("M1", "Moderate", "ManyModerate/1"), vulnerable("M2", "Moderate", "ManyModerate/1"), vulnerable("M3", "Moderate", "ManyModerate/1"),
			vulnerable("H1", "High", "ManyHigh/1"), vulnerable("H2", "High", "ManyHigh/1"), vulnerable("H3", "High", "ManyHigh/1"),
			vulnerable("C1", "Critical", "BringsCritical/1"), vulnerable("C2", "Low", "BringsCritical/1"),
		},
	}}}}}

	var got []string
	for _, c := range rootCauses(report) {
		got = append(got, c.name)
	}
	if got, want := strings.Join(got, " "), "BringsCritical/1 OneCritical/1 ManyHigh/1 OneHigh/1 ManyModerate/1"; got != want {
		t.Errorf("order = %s\nwant    %s", got, want)
	}
}
