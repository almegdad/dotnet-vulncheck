package vulncheck

import (
	"slices"
	"strings"
	"testing"
)

func TestSummaryShowsWhatBringsEachPackageIn(t *testing.T) {
	report, assets := loadFixtures(t)
	if err := annotate(&report.Projects[0], assets, 5, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}

	var out strings.Builder
	printSummary(&out, report, false, false)
	want := "\nVulnerable packages (2)\n-----------------------\n" +
		"  App.csproj [net8.0-windows] (1 direct, 1 transitive):\n" +
		"    - Direct.Vuln 1.0.0 (High): direct dependency\n" +
		"    - Deep.Vuln 2.1.0 (Moderate): brought in by Wrapper/3.0.0\n"
	if out.String() != want {
		t.Errorf("summary =\n%s\nwant\n%s", out.String(), want)
	}
}

func TestSummaryUnknownOrigin(t *testing.T) {
	report, _ := loadFixtures(t) // not annotated, as when the assets file could not be read

	var out strings.Builder
	printSummary(&out, report, false, false)
	if want := "Deep.Vuln 2.1.0 (Moderate): brought in by: unknown (see warnings)"; !strings.Contains(out.String(), want) {
		t.Errorf("summary is missing %q:\n%s", want, out.String())
	}
}

func TestSummaryNoVulnerablePackages(t *testing.T) {
	var out strings.Builder
	printSummary(&out, &Report{Projects: []Project{{Path: "C:/repo/Clean/Clean.csproj"}}}, false, false)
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
	printSummary(&out, report, false, false)
	want := "\nFix these first (3 causes, 4 vulnerable packages)\n-------------------------------------------------\n" +
		"  1. Mail 1.0.0 (High)\n     Why: vulnerable itself, and brings in 2 others\n     Fix: upgrade it, then run this again\n\n" +
		"  2. Mapper 1.0.0 (High)\n     Why: vulnerable itself\n     Fix: upgrade it, then run this again\n\n" +
		"  3. Log 2.0.0 (High)\n     Why: brings in Json 1.0.0\n     Fix: upgrade it, then run this again\n"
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
	printSummary(&out, report, false, false)
	want := "\nVulnerable packages (1)\n-----------------------\n" +
		"  App.csproj [net8.0] (1 direct):\n" +
		"    - Both 1.0.0 (Low): direct dependency\n" +
		"\nIgnored by NuGetAuditSuppress (2)\n---------------------------------\n" +
		"  App.csproj [net8.0]:\n" +
		"    - Both 1.0.0 (Critical): GHSA-1\n" +
		"    - Only 2.0.0 (High): GHSA-3\n"
	if out.String() != want {
		t.Errorf("summary =\n%s\nwant\n%s", out.String(), want)
	}
	if got := report.highestSeverity(); got != severityLow {
		t.Errorf("highestSeverity = %v, want Low: ignored findings must not count", got)
	}

	report.Projects[0].ignore([]string{"https://github.com/advisories/GHSA-1", "https://github.com/advisories/GHSA-2", "https://github.com/advisories/GHSA-3"})
	out.Reset()
	printSummary(&out, report, false, false)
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

func TestRootCauseWhyAndFix(t *testing.T) {
	version, none := "2.0.0", ""
	pkg := func(id string, fix *string) *uniquePackage {
		return &uniquePackage{id: id, version: "1.0.0", packages: []*Package{{FixedVersion: fix}}}
	}
	tests := []struct {
		name     string
		own      *uniquePackage
		bringsIn []*uniquePackage
		why, fix string
	}{
		{"itself", pkg("Top", &version), nil, "vulnerable itself", "upgrade to 2.0.0 or later"},
		{"itself, no fix", pkg("Top", &none), nil, "vulnerable itself", "no fixed version yet, see the advisory for a workaround"},
		{"itself, not looked up", pkg("Top", nil), nil, "vulnerable itself", "upgrade it, then run this again"},
		{"itself and one", pkg("Top", &version), []*uniquePackage{pkg("A", &version)}, "vulnerable itself, and brings in A 1.0.0", "upgrade to 2.0.0 or later, then run this again"},
		{"itself and more", pkg("Top", &version), []*uniquePackage{pkg("A", nil), pkg("B", nil)}, "vulnerable itself, and brings in 2 others", "upgrade to 2.0.0 or later, then run this again"},
		{"one", nil, []*uniquePackage{pkg("A", &version)}, "brings in A 1.0.0", "upgrade it, or add A 2.0.0 yourself"},
		{"one, no fix", nil, []*uniquePackage{pkg("A", &none)}, "brings in A 1.0.0", "upgrade it, then run this again"},
		{"more", nil, []*uniquePackage{pkg("A", &version), pkg("B", &version)}, "brings in 2 vulnerable packages", "upgrade it, or add the fixed versions above yourself"},
		{"more, one without a fix", nil, []*uniquePackage{pkg("A", &version), pkg("B", &none)}, "brings in 2 vulnerable packages", "upgrade it, then run this again"},
	}
	for _, tt := range tests {
		c := &rootCause{own: tt.own, bringsIn: map[string]*uniquePackage{}}
		for _, p := range tt.bringsIn {
			c.bringsIn[p.key()] = p
		}
		if got := c.why(); got != tt.why {
			t.Errorf("%s: why = %q, want %q", tt.name, got, tt.why)
		}
		if got := c.fix(false); got != tt.fix {
			t.Errorf("%s: fix = %q, want %q", tt.name, got, tt.fix)
		}
	}
}

func TestCausesCountOnlyExplainedPackages(t *testing.T) {
	vulnerable := func(id string, roots ...string) Package {
		return Package{ID: id, ResolvedVersion: "1.0.0", Vulnerabilities: []Vulnerability{{Severity: "High"}}, rootPackages: roots}
	}
	report := &Report{Projects: []Project{{Path: "App.csproj", Frameworks: []Framework{{Framework: "net8.0",
		TransitivePackages: []Package{vulnerable("A", "Top/1.0.0"), vulnerable("B", "Top/1.0.0"), vulnerable("NoPath")},
	}}}}}
	var out strings.Builder
	printSummary(&out, report, false, false)
	if want := "\nFix these first (1 cause, 2 vulnerable packages)\n"; !strings.Contains(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to contain %q", out.String(), want)
	}
}

func TestCauseNumbersLineUp(t *testing.T) {
	var causes []*rootCause
	for range 10 {
		causes = append(causes, &rootCause{name: "Top/1.0.0", own: &uniquePackage{packages: []*Package{{}}, vulnerabilities: []Vulnerability{{Severity: "High"}}}})
	}
	var out strings.Builder
	printCauses(&out, causes, false)
	for _, want := range []string{"\n   1. Top 1.0.0 (High)\n      Why:", "\n  10. Top 1.0.0 (High)\n      Why:"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}

func TestSummaryListsProjectsAlphabetically(t *testing.T) {
	packages := []Package{{ID: "A", ResolvedVersion: "1.0.0", Vulnerabilities: []Vulnerability{{Severity: "High", AdvisoryURL: "https://example.com/a"}}}}
	project := func(path string, frameworks ...string) Project {
		p := Project{Path: path}
		for _, f := range frameworks {
			p.Frameworks = append(p.Frameworks, Framework{Framework: f, TopLevelPackages: slices.Clone(packages)})
		}
		return p
	}
	report := &Report{Projects: []Project{
		project("a/Tests.csproj", "net8.0"), project("z/Api.csproj", "net8.0"), project("b/core.csproj", "net9.0", "net10.0"), project("a/Api.csproj", "net10.0"),
	}}
	headers := func() string {
		var out strings.Builder
		printSummary(&out, report, false, false)
		var got []string
		for line := range strings.Lines(out.String()) {
			if name, rest, ok := strings.Cut(strings.TrimSpace(line), ".csproj ["); ok {
				framework, _, _ := strings.Cut(rest, "]")
				got = append(got, name+" "+framework)
			}
		}
		return strings.Join(got, ", ")
	}
	const want = "Api net10.0, Api net8.0, core net9.0, core net10.0, Tests net8.0"
	if got := headers(); got != want {
		t.Errorf("projects = %s\nwant       %s", got, want)
	}

	for i := range report.Projects {
		report.Projects[i].ignore([]string{"https://example.com/a"})
	}
	if got := headers(); got != want {
		t.Errorf("ignored projects = %s\nwant               %s", got, want)
	}
	if report.Projects[0].Path != "a/Tests.csproj" {
		t.Error("the JSON report must keep its order")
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

func TestSummaryShowsFixes(t *testing.T) {
	fixed, none := "4.16.0", ""
	vulnerable := func(id, severity string, fix *string) Package {
		return Package{ID: id, ResolvedVersion: "1.0.0", FixedVersion: fix, Vulnerabilities: []Vulnerability{{Severity: severity, AdvisoryURL: "https://example.com/" + id}}}
	}
	packages := []Package{vulnerable("Mail", "Moderate", &fixed), vulnerable("Mapper.Long", "High", &none), vulnerable("Json", "Low", nil)}
	report := &Report{Projects: []Project{
		{Path: "A.csproj", Frameworks: []Framework{{Framework: "net8.0", TopLevelPackages: packages}}},
		{Path: "B.csproj", Frameworks: []Framework{{Framework: "net8.0", TopLevelPackages: packages[:1]}}},
	}}

	var out strings.Builder
	printSummary(&out, report, true, false)
	want := "\nFixed versions (1 of 3)\n-----------------------\n" +
		"  Package      Dependency  Version  Fixed in  Severity\n" +
		"  Mapper.Long  direct      1.0.0    none yet  High\n" +
		"  Mail         direct      1.0.0    4.16.0    Moderate\n" +
		"  Json         direct      1.0.0    unknown   Low\n"
	if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "Vulnerable packages (3 unique, 4 in total)\n") {
		t.Errorf("summary =\n%s\nwant it to contain\n%s", out.String(), want)
	}

	out.Reset()
	printSummary(&out, report, true, true)
	if got := out.String(); strings.Count(got, ansiGreen) != 2 || !strings.Contains(got, ansiGreen+"4.16.0"+ansiReset+"    ") || !strings.Contains(got, "upgrade to "+ansiGreen+"4.16.0"+ansiReset) {
		t.Errorf("only the fixed version, in both sections, should be green:\n%q", got)
	}
}

func TestSummaryListsWorstSeverityFirstInEachProject(t *testing.T) {
	vulnerable := func(id, severity string) Package {
		return Package{ID: id, ResolvedVersion: "1.0.0", broughtInBy: []string{"Top/1.0.0"}, Vulnerabilities: []Vulnerability{{Severity: severity, AdvisoryURL: "https://example.com/" + id}}}
	}
	report := &Report{Projects: []Project{
		{Path: "A.csproj", Frameworks: []Framework{{Framework: "net8.0",
			TopLevelPackages:   []Package{vulnerable("DirectLow", "Low"), vulnerable("DirectHigh", "High")},
			TransitivePackages: []Package{vulnerable("AnyHigh", "High"), vulnerable("Worst", "Critical")},
		}}},
		{Path: "other/A.csproj", Frameworks: []Framework{{Framework: "net8.0", // the same name, but another project
			TopLevelPackages: []Package{vulnerable("Second", "Critical")},
		}}},
	}}
	want := "  A.csproj [net8.0] (2 direct, 2 transitive):\n" +
		"    - Worst 1.0.0 (Critical): brought in by Top/1.0.0\n" +
		"    - DirectHigh 1.0.0 (High): direct dependency\n" +
		"    - AnyHigh 1.0.0 (High): brought in by Top/1.0.0\n" +
		"    - DirectLow 1.0.0 (Low): direct dependency\n" +
		"\n  A.csproj [net8.0] (1 direct):\n" +
		"    - Second 1.0.0 (Critical): direct dependency\n"
	var out strings.Builder
	printSummary(&out, report, false, false)
	if !strings.Contains(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to contain\n%s", out.String(), want)
	}
	if strings.Contains(out.String(), "Fixed versions") {
		t.Error("--no-fixes should leave out the fixed versions")
	}

	report.Projects[0].ignore([]string{"https://example.com/DirectLow", "https://example.com/Worst"})
	out.Reset()
	printSummary(&out, report, false, false)
	if want := "    - Worst 1.0.0 (Critical): Worst\n    - DirectLow 1.0.0 (Low): DirectLow\n"; !strings.Contains(out.String(), want) {
		t.Errorf("ignored packages are not worst first:\n%s", out.String())
	}
}
