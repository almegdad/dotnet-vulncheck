package vulncheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// minSDKMajor is the oldest SDK whose "list package" supports JSON output and
// whose "msbuild" supports -getProperty.
const minSDKMajor = 8

// nounFirstSDKMajor is the SDK that introduced "dotnet package list"; it also
// restores by default, which this tool turns off because it restores explicitly.
const nounFirstSDKMajor = 10

const nugetOrgURL = "https://api.nuget.org/v3/index.json"

// dotnet runs .NET CLI commands. Every command runs in the input's directory so
// the SDK chosen by the repository's global.json is used, the same one its own
// builds use.
type dotnet struct {
	dir string
	sdk sdkVersion
}

type sdkVersion struct {
	major, minor int
	text         string
}

func (v sdkVersion) String() string { return v.text }

func newDotnet(ctx context.Context, dir string) (*dotnet, error) {
	d := &dotnet{dir: dir}
	out, err := d.run(ctx, "--version")
	if err != nil {
		return nil, fmt.Errorf("the .NET SDK does not work here\nhint: install SDK %d or later, or check global.json in %s\n%w", minSDKMajor, dir, err)
	}
	if d.sdk, err = parseSDKVersion(string(out)); err != nil {
		return nil, err
	}
	if d.sdk.major < minSDKMajor {
		return nil, fmt.Errorf(".NET SDK %s is too old\nhint: install SDK %d or later, or check global.json in %s", d.sdk, minSDKMajor, dir)
	}
	return d, nil
}

// parseSDKVersion parses "dotnet --version" output such as "8.0.404" or "10.0.100-rc.2.25502.107".
func parseSDKVersion(s string) (sdkVersion, error) {
	text := strings.TrimSpace(s)
	release, _, _ := strings.Cut(text, "-")
	parts := strings.Split(release, ".")
	if len(parts) < 2 {
		return sdkVersion{}, fmt.Errorf("unrecognized .NET SDK version %q", text)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return sdkVersion{}, fmt.Errorf("unrecognized .NET SDK version %q", text)
	}
	return sdkVersion{major: major, minor: minor, text: text}, nil
}

func (d *dotnet) restore(ctx context.Context, input, nugetConfig string) error {
	if _, err := d.run(ctx, restoreArgs(input, nugetConfig)...); err != nil {
		return fmt.Errorf("the restore failed, so the result can be incomplete\nhint: fix the problem below, or add --no-restore if the packages are already restored\n%w", err)
	}
	return nil
}

// restoreArgs turns NuGet Audit off for this restore only: the scan that follows
// reports the same vulnerabilities, and in repositories that treat warnings as
// errors the audit would fail the restore before the scan could run.
func restoreArgs(input, nugetConfig string) []string {
	args := []string{"restore", input, "-p:NuGetAudit=false"}
	if nugetConfig != "" {
		args = append(args, "--configfile", nugetConfig)
	}
	return args
}

// listVulnerable returns both a report and an error when only part of the input
// could be checked.
func (d *dotnet) listVulnerable(ctx context.Context, input, nugetConfig string, sources []string) (*Report, error) {
	out, runErr := d.run(ctx, listVulnerableArgs(d.sdk.major, input, nugetConfig, sources)...)
	report, err := parseVulnerable(out, runErr)
	if err != nil && needsLogin(err) {
		err = fmt.Errorf("a package source needs a login\nhint: vulnerability data comes from nuget.org, so add --source %s to avoid private feeds\n%w", nugetOrgURL, err)
	}
	return report, err
}

// needsLogin looks for the HTTP status as .NET writes it, "401 (Unauthorized)". The
// number alone is also in folder names, such as the one of SDK 8.0.401.
func needsLogin(err error) bool { return strings.Contains(err.Error(), "401 (") }

// parseVulnerable reads the vulnerable-package list. dotnet fails when it cannot
// check one of the projects, but still lists the findings of the others; those are
// returned together with the error. Without findings the report is nil, so that a
// failed check never looks like a clean result.
func parseVulnerable(out []byte, runErr error) (*Report, error) {
	var report Report
	if err := json.Unmarshal(out, &report); err != nil {
		if runErr != nil {
			return nil, runErr
		}
		return nil, fmt.Errorf("parsing the output of 'dotnet list package': %w", err)
	}

	err := runErr
	if problems := report.errorProblems(); len(problems) > 0 {
		err = fmt.Errorf("dotnet could not check everything:\n  %s", strings.Join(problems, "\n  "))
	}
	if err != nil && report.highestSeverity() == severityNone {
		return nil, err
	}
	return &report, err
}

// listVulnerableArgs builds the vulnerable-package list command for the SDK in use.
func listVulnerableArgs(sdkMajor int, input, nugetConfig string, sources []string) []string {
	var args []string
	if sdkMajor >= nounFirstSDKMajor {
		args = []string{"package", "list", "--project", input, "--no-restore"}
	} else {
		args = []string{"list", input, "package"}
	}
	args = append(args, "--vulnerable", "--include-transitive", "--format", "json", "--output-version", "1")
	if nugetConfig != "" {
		args = append(args, "--config", nugetConfig)
	}
	for _, source := range sources {
		args = append(args, "--source", source)
	}
	return args
}

// nugetOrgAuditConfig writes a temporary NuGet.config that takes vulnerability data
// from nuget.org. nuget.org is an audit source only: NuGet downloads its public list
// and compares it on this computer. As a package source, it would be asked about
// every package by name, private ones included. An empty folder is the only package
// source, so SDK 8, which has no audit sources, finds nothing and is not trusted.
func nugetOrgAuditConfig() (path string, remove func(), err error) {
	dir, err := os.MkdirTemp("", "dotnet-vulncheck-")
	if err != nil {
		return "", nil, err
	}
	remove = func() { os.RemoveAll(dir) }

	path = filepath.Join(dir, "nuget.config")
	if err := os.WriteFile(path, []byte(nugetOrgAuditXML), 0o600); err != nil {
		remove()
		return "", nil, err
	}
	return path, remove, nil
}

const nugetOrgAuditXML = `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="none" value="." />
  </packageSources>
  <auditSources>
    <clear />
    <add key="nuget.org" value="` + nugetOrgURL + `" />
  </auditSources>
</configuration>
`

type projectSettings struct {
	assetsFile string
	suppressed []string // advisory URLs in NuGetAuditSuppress
}

// projectSettings asks MSBuild for the project's settings, which also covers
// custom output layouts and items from Directory.Build.props. When that fails, it
// returns the default assets file and nothing suppressed, together with the error.
func (d *dotnet) projectSettings(ctx context.Context, project string) (projectSettings, error) {
	out, err := d.run(ctx, "msbuild", project, "-getProperty:ProjectAssetsFile", "-getItem:NuGetAuditSuppress", "-nologo")
	var settings projectSettings
	if err == nil {
		settings, err = parseProjectSettings(out)
	}
	if settings.assetsFile == "" {
		settings.assetsFile = filepath.Join(filepath.Dir(project), "obj", "project.assets.json")
	}
	return settings, err
}

func parseProjectSettings(out []byte) (projectSettings, error) {
	var result struct {
		Properties struct{ ProjectAssetsFile string }
		Items      struct {
			NuGetAuditSuppress []struct{ Identity string }
		}
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return projectSettings{}, fmt.Errorf("parsing the output of 'dotnet msbuild': %w", err)
	}
	settings := projectSettings{assetsFile: result.Properties.ProjectAssetsFile}
	for _, item := range result.Items.NuGetAuditSuppress {
		settings.suppressed = append(settings.suppressed, item.Identity)
	}
	return settings, nil
}

// run returns the command's standard output, also when the command fails.
func (d *dotnet) run(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "dotnet", args...)
	cmd.Dir = d.dir
	cmd.WaitDelay = 5 * time.Second // do not wait longer for programs that dotnet left running
	// English output keeps error messages and hints predictable.
	cmd.Env = append(os.Environ(), "DOTNET_CLI_UI_LANGUAGE=en", "DOTNET_NOLOGO=1")

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		details := strings.TrimSpace(stderr.String() + "\n" + stdout.String())
		return stdout.Bytes(), fmt.Errorf("dotnet %s: %w\n%s", strings.Join(args, " "), err, details)
	}
	return stdout.Bytes(), nil
}

// workingDir is the directory dotnet commands run in: the input itself when it
// is a directory, otherwise the directory of the solution or project file.
func workingDir(input string) string {
	if info, err := os.Stat(input); err == nil && info.IsDir() {
		return input
	}
	return filepath.Dir(input)
}
