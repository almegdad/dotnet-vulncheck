package vulncheck

import (
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestListVulnerableArgs(t *testing.T) {
	common := []string{"--vulnerable", "--include-transitive", "--format", "json", "--output-version", "1"}

	tests := []struct {
		name     string
		sdkMajor int
		config   string
		sources  []string
		want     []string
	}{
		{
			name:     "SDK 8 uses the verb-first form",
			sdkMajor: 8,
			want:     append([]string{"list", "app.sln", "package"}, common...),
		},
		{
			name:     "SDK 10 uses the noun-first form without implicit restore",
			sdkMajor: 10,
			want:     append([]string{"package", "list", "--project", "app.sln", "--no-restore"}, common...),
		},
		{
			name:     "config and sources are passed only when set",
			sdkMajor: 11,
			config:   "nuget.config",
			sources:  []string{"https://api.nuget.org/v3/index.json"},
			want: append(append([]string{"package", "list", "--project", "app.sln", "--no-restore"}, common...),
				"--config", "nuget.config", "--source", "https://api.nuget.org/v3/index.json"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := listVulnerableArgs(tt.sdkMajor, "app.sln", tt.config, tt.sources)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestRestoreArgs(t *testing.T) {
	want := []string{"restore", "app.sln", "-p:NuGetAudit=false", "--configfile", "nuget.config"}
	if got := restoreArgs("app.sln", "nuget.config"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestParseVulnerable(t *testing.T) {
	const problem = `"problems": [{ "project": "Old.csproj", "level": "error", "text": "Old.csproj is not supported" }],`
	withProblem := strings.Replace(listOutput, `"sources"`, problem+`"sources"`, 1)
	exit1 := errors.New("exit status 1")

	tests := []struct {
		name       string
		out        string
		runErr     error
		wantReport bool
		wantErr    string
	}{
		{"success", listOutput, nil, true, ""},
		{"findings are kept when one project fails", withProblem, exit1, true, "Old.csproj is not supported"},
		{"an error problem counts even when dotnet exits 0", withProblem, nil, true, "Old.csproj is not supported"},
		{"a failure without findings has no report", `{` + problem + `"projects": []}`, exit1, false, "Old.csproj is not supported"},
		{"a failure without JSON keeps dotnet's error", "MSBUILD : error", exit1, false, "exit status 1"},
		{"invalid JSON", "oops", nil, false, "parsing the output"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, err := parseVulnerable([]byte(tt.out), tt.runErr)
			if (report != nil) != tt.wantReport {
				t.Errorf("report = %v, want a report: %v", report, tt.wantReport)
			}
			if tt.wantErr == "" && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseSDKVersion(t *testing.T) {
	tests := []struct {
		in           string
		major, minor int
		wantErr      bool
	}{
		{in: "8.0.404\n", major: 8, minor: 0},
		{in: "10.0.100-rc.2.25502.107", major: 10, minor: 0},
		{in: "11.0.100", major: 11, minor: 0},
		{in: "garbage", wantErr: true},
	}
	for _, tt := range tests {
		v, err := parseSDKVersion(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseSDKVersion(%q) should fail", tt.in)
			}
			continue
		}
		if err != nil || v.major != tt.major || v.minor != tt.minor {
			t.Errorf("parseSDKVersion(%q) = %d.%d, %v", tt.in, v.major, v.minor, err)
		}
	}
}

func TestParseProjectSettings(t *testing.T) {
	got, err := parseProjectSettings([]byte(`{
  "Properties": { "ProjectAssetsFile": "C:\\repo\\obj\\project.assets.json" },
  "Items": { "NuGetAuditSuppress": [{ "Identity": "https://github.com/advisories/GHSA-1", "Filename": "GHSA-1" }] }
}`))
	want := projectSettings{assetsFile: `C:\repo\obj\project.assets.json`, suppressed: []string{"https://github.com/advisories/GHSA-1"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parseProjectSettings = %+v, %v; want %+v", got, err, want)
	}

	if got, err := parseProjectSettings([]byte("not JSON")); err == nil || got.suppressed != nil {
		t.Errorf("invalid output: got %+v, %v; want an error and nothing suppressed", got, err)
	}
}

// NuGet asks package sources about packages by name, so nuget.org must only be an
// audit source in the automatic fallback.
func TestFallbackConfigDoesNotSendPackageNames(t *testing.T) {
	path, remove, err := nugetOrgAuditConfig()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	type source struct {
		Value string `xml:"value,attr"`
	}
	var config struct {
		Packages []source `xml:"packageSources>add"`
		Audit    []source `xml:"auditSources>add"`
	}
	if err := xml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if want := []source{{"."}}; !reflect.DeepEqual(config.Packages, want) {
		t.Errorf("package sources = %v, want only the empty folder", config.Packages)
	}
	if want := []source{{nugetOrgURL}}; !reflect.DeepEqual(config.Audit, want) {
		t.Errorf("audit sources = %v, want %v", config.Audit, want)
	}

	remove()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Error("the temporary folder was not removed")
	}
}

func TestNeedsLogin(t *testing.T) {
	for text, want := range map[string]bool{
		"Response status code does not indicate success: 401 (Unauthorized).": true,
		"C:/Program Files/dotnet/sdk/8.0.401/NuGet.targets: error NU1301":     false,
	} {
		if got := needsLogin(errors.New(text)); got != want {
			t.Errorf("needsLogin(%q) = %v, want %v", text, got, want)
		}
	}
}
