package vulncheck

import (
	"strings"
	"testing"
)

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
	want := "\nWhat to fix first (3 packages cause all 4 vulnerable ones)\n----------------------------------------------------------\n" +
		"  1. Mail 1.0.0 (High)\n     Why: vulnerable itself, and brings in 2 others\n     Fix: upgrade it, then run this again\n\n" +
		"  2. Mapper 1.0.0 (High)\n     Why: vulnerable itself\n     Fix: upgrade it, then run this again\n\n" +
		"  3. Log 2.0.0 (High)\n     Why: brings in Json 1.0.0\n     Fix: upgrade it, then run this again\n"
	if !strings.HasSuffix(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to end with\n%s", out.String(), want)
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
	if want := "\nWhat to fix first (1 package causes 2 of 3 vulnerable ones)\n"; !strings.Contains(out.String(), want) {
		t.Errorf("summary =\n%s\nwant it to contain %q", out.String(), want)
	}
}

func TestCauseNumbersLineUp(t *testing.T) {
	var causes []*rootCause
	for range 10 {
		causes = append(causes, &rootCause{name: "Top/1.0.0", own: &uniquePackage{packages: []*Package{{}}, vulnerabilities: []Vulnerability{{Severity: "High"}}}})
	}
	var out strings.Builder
	printCauses(&out, causes, 1, false)
	for _, want := range []string{"\n   1. Top 1.0.0 (High)\n      Why:", "\n  10. Top 1.0.0 (High)\n      Why:"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}
