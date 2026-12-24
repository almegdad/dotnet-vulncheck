package vulncheck

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	mapperRanges = `{"events":[{"introduced":"16.0.0"},{"fixed":"16.3.0"}]},{"events":[{"introduced":"0"},{"fixed":"15.1.4"}]}`
	advisoryA    = "GHSA-aaaa-aaaa-aaaa"
	advisoryB    = "GHSA-bbbb-bbbb-bbbb"
)

// osvServer answers with the given ranges for each advisory of the package
// "Mapper", and records what was requested.
func osvServer(t *testing.T, ranges map[string]string) (url string, requested func() []string) {
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.String())
		mu.Unlock()
		body, ok := ranges[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"affected":[{"package":{"ecosystem":"npm","name":"mapper"},"ranges":[{"events":[{"introduced":"0"}]}]},
			{"package":{"ecosystem":"NuGet","name":"mapper"},"ranges":[%s]}]}`, body)
	}))
	t.Cleanup(server.Close)
	return server.URL + "/", func() []string { mu.Lock(); defer mu.Unlock(); return paths }
}

func mapperReport(version string, ids ...string) *Report {
	pkg := Package{ID: "Mapper", ResolvedVersion: version}
	for _, id := range ids {
		pkg.Vulnerabilities = append(pkg.Vulnerabilities, Vulnerability{Severity: "High", AdvisoryURL: "https://github.com/advisories/" + id})
	}
	return &Report{Projects: []Project{{Path: "Secret.csproj", Frameworks: []Framework{{Framework: "net8.0", TopLevelPackages: []Package{pkg}}}}}}
}

func TestFixedVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		ranges  map[string]string
		want    string
	}{
		{"same release line", "16.1.1", map[string]string{advisoryA: mapperRanges}, "16.3.0"},
		{"closest of two later fixes", "14.0.0", map[string]string{advisoryA: mapperRanges}, "15.1.4"},
		{"highest of several advisories", "1.7.0", map[string]string{
			advisoryA: `{"events":[{"introduced":"0"},{"fixed":"1.10.2"}]}`,
			advisoryB: `{"events":[{"introduced":"0"},{"fixed":"1.11.4"}]}`,
		}, "1.11.4"},
		{"fix that another advisory affects", "8.0.0", map[string]string{
			advisoryA: `{"events":[{"introduced":"0"},{"fixed":"9.0.0"}]}`,
			advisoryB: `{"events":[{"introduced":"0"},{"fixed":"8.0.2"},{"introduced":"9.0.0"},{"fixed":"9.0.5"}]}`,
		}, "9.0.5"},
		{"no fix", "2.0.0", map[string]string{advisoryA: `{"events":[{"introduced":"0"}]}`}, "none yet"},
		{"no fix, only the last affected version", "2.0.0", map[string]string{advisoryA: `{"events":[{"introduced":"0"},{"last_affected":"2.0.0"}]}`}, "none yet"},
		{"one of two without a fix", "2.0.0", map[string]string{
			advisoryA: `{"events":[{"introduced":"0"},{"fixed":"3.0.0"}]}`,
			advisoryB: `{"events":[{"introduced":"0"}]}`,
		}, "none yet"},
		{"OSV does not list the version", "17.0.0", map[string]string{advisoryA: mapperRanges}, "unknown"},
		{"unreadable version", "2.0.0", map[string]string{advisoryA: `{"events":[{"introduced":"0"},{"fixed":"3.0\u001b[2J"}]}`}, "unknown"},
		{"events out of order", "2.0.0", map[string]string{advisoryA: `{"events":[{"fixed":"3.0.0"},{"introduced":"0"}]}`}, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url, _ := osvServer(t, tt.ranges)
			var ids []string
			for id := range tt.ranges {
				ids = append(ids, id)
			}
			report := mapperReport(tt.version, ids...)
			if err := report.addFixedVersions(context.Background(), http.DefaultClient, url); err != nil {
				t.Fatal(err)
			}
			if got, _ := report.uniquePackages()[0].fixText(); got != tt.want {
				t.Errorf("fix = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFixedVersionLookupFailureIsUnknown(t *testing.T) {
	url, _ := osvServer(t, map[string]string{advisoryA: mapperRanges})
	report := mapperReport("16.1.1", advisoryA, advisoryB) // B gives 404
	err := report.addFixedVersions(context.Background(), http.DefaultClient, url)
	if err == nil || !strings.Contains(err.Error(), "1 of 2 advisories") {
		t.Errorf("err = %v, want 1 of 2 advisories", err)
	}
	if got, _ := report.uniquePackages()[0].fixText(); got != "unknown" {
		t.Errorf("fix = %q: a version that fixes only one of two must not be shown", got)
	}
	if report.highestSeverity() != severityHigh {
		t.Error("the lookup must not change the findings")
	}
}

func TestLookupSendsOnlyAdvisoryIDs(t *testing.T) {
	url, requested := osvServer(t, map[string]string{advisoryA: mapperRanges})
	report := mapperReport("16.1.1", advisoryA)
	report.Projects = append(report.Projects, mapperReport("16.1.1", advisoryA, "internal-name?x=1").Projects...)
	if err := report.addFixedVersions(context.Background(), http.DefaultClient, url); err == nil {
		t.Error("an advisory that is not from GitHub should be reported as not looked up")
	}
	if got := strings.Join(requested(), " "); got != "/"+advisoryA {
		t.Errorf("requested %q, want only the advisory, once", got)
	}
}
