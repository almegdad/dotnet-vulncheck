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
	want := "\nVulnerable packages (2)\n-----------------------\n" +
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
	want := "\nStart with these packages (3)\n-----------------------------\n" +
		"  Mail 1.0.0 (Moderate): vulnerable itself, and brings in 2 more: 2 High\n" +
		"  Mapper 1.0.0 (High): vulnerable itself\n" +
		"  Log 2.0.0: brings in 1 vulnerable package: 1 High\n"
	if !strings.HasSuffix(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to end with\n%s", out.String(), want)
	}
}

func TestVerdict(t *testing.T) {
	tests := []struct {
		highest, failOn severity
		ignored         int
		want            string
	}{
		{severityHigh, severityHigh, 2, "\nfailed: found High vulnerabilities (--fail-on high)\n"},
		{severityCritical, severityModerate, 0, "\nfailed: found Critical vulnerabilities (--fail-on moderate)\n"},
		{severityModerate, severityHigh, 2, "\npassed: nothing at or above High, 2 ignored (--fail-on high)\n"},
		{severityNone, severityLow, 0, "\npassed: nothing at or above Low (--fail-on low)\n"},
	}
	for _, tt := range tests {
		var out strings.Builder
		printVerdict(&out, tt.highest, tt.failOn, tt.ignored, false)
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

func TestSummaryListsIgnoredPackages(t *testing.T) {
	report := &Report{Projects: []Project{{Path: "App.csproj", Frameworks: []Framework{{
		Framework: "net8.0",
		TopLevelPackages: []Package{
			{ID: "Both", ResolvedVersion: "1.0.0", Vulnerabilities: []Vulnerability{
				{Severity: "Critical", AdvisoryURL: "https://github.com/advisories/GHSA-1"},
				{Severity: "Low", AdvisoryURL: "https://github.com/advisories/GHSA-2"},
			}},
			{ID: "Only", ResolvedVersion: "2.0.0", Vulnerabilities: []Vulnerability{{Severity: "High", AdvisoryURL: "https://github.com/advisories/GHSA-3"}}},
		},
	}}}}}

	report.Projects[0].ignore([]string{"https://github.com/advisories/GHSA-1", "https://github.com/advisories/GHSA-3"})
	var out strings.Builder
	printSummary(&out, report, false)
	want := "\nVulnerable packages (1)\n-----------------------\n" +
		"  App.csproj [net8.0]\n" +
		"    Both 1.0.0 (Low): direct dependency\n" +
		"\nIgnored by NuGetAuditSuppress (2)\n---------------------------------\n" +
		"  App.csproj [net8.0]\n" +
		"    Both 1.0.0 (Critical): GHSA-1\n" +
		"    Only 2.0.0 (High): GHSA-3\n"
	if out.String() != want {
		t.Errorf("summary =\n%s\nwant\n%s", out.String(), want)
	}
	if got := report.highestSeverity(); got != severityLow {
		t.Errorf("highestSeverity = %v, want Low: ignored findings must not count", got)
	}

	report.Projects[0].ignore([]string{"https://github.com/advisories/GHSA-1", "https://github.com/advisories/GHSA-2", "https://github.com/advisories/GHSA-3"})
	out.Reset()
	printSummary(&out, report, false)
	if want := "no vulnerable packages found, except 2 ignored\n\nIgnored by NuGetAuditSuppress (2)\n"; !strings.HasPrefix(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to start with\n%s", out.String(), want)
	}
}

func TestSeverityLabelLinksInTerminalOnly(t *testing.T) {
	vulnerabilities := []Vulnerability{
		{Severity: "Low", AdvisoryURL: "https://example.com/low"},
		{Severity: "High", AdvisoryURL: "https://example.com/high"},
		{Severity: "Low", AdvisoryURL: "https://example.com/low"}, // the same one from another project
		{Severity: "Low", AdvisoryURL: "https://example.com/\x1b[2J"},
	}
	if got := severityLabel(vulnerabilities, false); got != "High" {
		t.Errorf("without color = %q, want only the severity", got)
	}
	want := "\x1b[31mHigh\x1b[0m" +
		", \x1b]8;;https://example.com/high\x1b\\advisory 1\x1b]8;;\x1b\\" +
		", \x1b]8;;https://example.com/low\x1b\\advisory 2\x1b]8;;\x1b\\"
	if got := severityLabel(vulnerabilities, true); got != want {
		t.Errorf("with color =\n%q\nwant\n%q", got, want)
	}
}

func TestSeverityLabelLimitsLinks(t *testing.T) {
	var vulnerabilities []Vulnerability
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		vulnerabilities = append(vulnerabilities, Vulnerability{Severity: "High", AdvisoryURL: "https://example.com/" + id})
	}
	got := severityLabel(vulnerabilities, true)
	if links := strings.Count(got, "https://"); links != 3 || !strings.HasSuffix(got, ", +2 more") {
		t.Errorf("label = %q, want 3 links and then +2 more", got)
	}
}

func TestSeverityCountsWorstFirst(t *testing.T) {
	c := &rootCause{name: "Core/1.0.0", bringsIn: map[string]severity{
		"a": severityModerate, "b": severityHigh, "c": severityCritical, "d": severityHigh, "e": severityLow,
	}}
	if got, want := c.describe(false), "Core 1.0.0: brings in 5 vulnerable packages: 1 Critical, 2 High, 1 Moderate, 1 Low"; got != want {
		t.Errorf("describe = %q, want %q", got, want)
	}
	if got := c.describe(true); strings.Contains(got, "advisory") {
		t.Errorf("a group must not have advisory links: %q", got)
	}
}
