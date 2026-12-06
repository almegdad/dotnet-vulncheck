# dotnet-vulncheck

[![CI](https://github.com/almegdad/dotnet-vulncheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/almegdad/dotnet-vulncheck/actions/workflows/ci.yml)

Finds vulnerable NuGet packages in a .NET solution and, for every vulnerable
**transitive** package, tells you **which of your direct dependencies brings it
in**, so you know what to upgrade.

## The problem

Your build or security scanner reports something like this:

```text
warning NU1903: Package 'System.Text.Json' 8.0.0 has a known high severity vulnerability, https://github.com/advisories/GHSA-8g4q-xg66-9fp4
```

But your projects never reference `System.Text.Json`. It is a **transitive**
package: one of the packages you do reference depends on it, perhaps several
levels down. Microsoft's guidance is to upgrade the package closest to your
direct references first, but the warning does not say which package that is.

The .NET SDK tells you *what* is vulnerable, not *where it comes from*:

- NuGet Audit (the NU1901 to NU1904 warnings from `dotnet restore`) and
  `dotnet package list --vulnerable --include-transitive` list the vulnerable
  packages, without the dependency path.
- `dotnet nuget why <package>` shows the path, for one package at a time.

With one or two findings that is fine. With many findings across many
projects, it is a lot of manual work.

## What dotnet-vulncheck does

One command lists every vulnerable package in every project, and for each
transitive one, the direct dependency that brings it in:

![dotnet vulncheck output: each vulnerable package in each project, with its severity and the direct dependency that brings it in](docs/screenshot.png)

Read a line like this:

```text
MimeKit 4.7.1 (Moderate): brought in by MailKit/4.7.1.1
```

as: *MimeKit is vulnerable, and it is there because of MailKit, so try
upgrading MailKit.* The package after "brought in by" is the one to upgrade,
remove, or report upstream. "direct dependency" means you reference the
vulnerable package yourself.

The vulnerability data is the same as NuGet Audit's, so the findings match
your restore warnings. `--output` also writes a JSON report with the full
dependency paths, and `--fail-on` can fail a CI build.

<details>
<summary>The same output as text</summary>

```text
> dotnet vulncheck

15 vulnerable package(s):
  Shop.Api.csproj [net8.0]
    Azure.Identity 1.7.0 (High): brought in by Shop.Infrastructure/1.0.0
    MailKit 4.7.1.1 (Moderate): brought in by Shop.Infrastructure/1.0.0
    Microsoft.Data.SqlClient 5.1.1 (High): brought in by Shop.Infrastructure/1.0.0
    Microsoft.IdentityModel.JsonWebTokens 6.24.0 (Moderate): brought in by Shop.Infrastructure/1.0.0
    MimeKit 4.7.1 (Moderate): brought in by Shop.Infrastructure/1.0.0
    System.IdentityModel.Tokens.Jwt 6.24.0 (Moderate): brought in by Shop.Infrastructure/1.0.0
    System.Security.Cryptography.Pkcs 8.0.0 (High): brought in by Shop.Infrastructure/1.0.0
    System.Text.Json 8.0.0 (High): brought in by Serilog.AspNetCore/8.0.0, Shop.Infrastructure/1.0.0
  Shop.Infrastructure.csproj [net8.0]
    MailKit 4.7.1.1 (Moderate): direct dependency
    Microsoft.Data.SqlClient 5.1.1 (High): direct dependency
    Azure.Identity 1.7.0 (High): brought in by Microsoft.Data.SqlClient/5.1.1
    Microsoft.IdentityModel.JsonWebTokens 6.24.0 (Moderate): brought in by Microsoft.Data.SqlClient/5.1.1
    MimeKit 4.7.1 (Moderate): brought in by MailKit/4.7.1.1
    System.IdentityModel.Tokens.Jwt 6.24.0 (Moderate): brought in by Microsoft.Data.SqlClient/5.1.1
    System.Security.Cryptography.Pkcs 8.0.0 (High): brought in by MailKit/4.7.1.1
```

</details>

## Install

Download the archive for your platform from the
[latest release](https://github.com/almegdad/dotnet-vulncheck/releases/latest)
(Windows, Linux, macOS; x64 and arm64), extract it, and put
`dotnet-vulncheck` (`dotnet-vulncheck.exe` on Windows) in a folder on your
`PATH`. `checksums.txt` in the release has the SHA-256 of each archive.

The binaries are not code-signed. If macOS blocks the downloaded file, run
`xattr -d com.apple.quarantine dotnet-vulncheck`.

With Go installed, you can instead run:

```shell
go install github.com/almegdad/dotnet-vulncheck@latest
```

or build from source with `go build .`.

The .NET CLI runs any `dotnet-<name>` executable on `PATH` as `dotnet <name>`,
so both of these work:

```shell
dotnet vulncheck
dotnet-vulncheck
```

It is a plain executable, not a NuGet tool package, so `dotnet tool install`
is not needed.

`dotnet vulncheck --version` shows the installed version. To update, download
the new release or run the `go install` command again.

### Requirements

- .NET SDK 8.0 or later.
- The SDK selected by the repository's `global.json` is used, the same one its
  own builds use. If that SDK is not installed, `dotnet vulncheck` fails
  before the tool starts, because the dotnet host resolves the SDK first;
  `dotnet-vulncheck` then reports the same error with exit code 2.
- Go 1.24 or later to build. No third-party Go modules.

## Usage

```text
dotnet vulncheck [<PROJECT | SOLUTION | DIRECTORY>] [options]
```

Like other dotnet commands, it uses the solution or project in the current
directory when no path is given. A directory with exactly one solution file
uses that solution, even if a project file sits next to it (dotnet itself
refuses that layout).

```shell
dotnet vulncheck
dotnet vulncheck src/MyApp.sln --fail-on high
dotnet vulncheck --output vulns.json
dotnet vulncheck --no-restore --source https://api.nuget.org/v3/index.json
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--fail-on <severity>` | `none` | Exit with code 1 if a vulnerability of this severity or higher is found: `none`, `low`, `moderate`, `high`, `critical`. |
| `--output <file>` | stdout | Write the JSON report to this file. |
| `--no-restore` | off | Skip `dotnet restore`. `project.assets.json` files must already exist. |
| `--nuget-config <file>` | repository's own | NuGet.config used for the restore and the vulnerability lookup. |
| `--source <url>` | from NuGet.config | Package source for the vulnerability lookup. Repeatable. |
| `--max-paths <int>` | `5` | Dependency paths kept per direct dependency, shortest first. `0` keeps all. |
| `--timeout <duration>` | none | Stop after this duration, e.g. `10m`. |
| `--version` | | Show the tool version and exit. |

Options can come before or after the path, and single-dash forms
(`-fail-on`) work too.

Only the JSON report goes to stdout. Progress, warnings, and the summary go to
stderr, so `dotnet vulncheck > report.json` works.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan completed; nothing at or above `--fail-on`. |
| 1 | Scan completed; vulnerabilities at or above `--fail-on` were found. |
| 2 | Error: bad options, restore failed, `dotnet` failed, and so on. |

If the dependency paths of one project cannot be computed (for example, its
assets file is missing), the scan continues. That project gets an `error`
field in the report, its findings are still listed, and the exit code is 2.

An unrecognized severity from NuGet is treated as critical, so `--fail-on`
fails closed.

## Output

The report is the JSON from `dotnet package list --vulnerable
--include-transitive --format json --output-version 1`, unchanged, with two
fields added to each vulnerable transitive package (and `error` on a project
whose paths could not be computed):

```json
{
  "id": "MimeKit",
  "resolvedVersion": "4.7.1",
  "vulnerabilities": [{ "severity": "Moderate", "advisoryurl": "https://github.com/advisories/GHSA-..." }],
  "topLevelDependency": ["MailKit/4.7.1.1"],
  "dependencyGraph": [
    ["MailKit/4.7.1.1", "MimeKit/4.7.1"]
  ]
}
```

- `topLevelDependency`: the project's direct dependencies (packages or project
  references) that bring the package in.
- `dependencyGraph`: paths from those direct dependencies to the package,
  shortest first, at most `--max-paths` per direct dependency.

## CI examples

A build agent starts without dotnet-vulncheck, so each pipeline installs it
first and then runs `dotnet vulncheck`. The GitHub Actions example builds it
with Go; the Azure Pipelines example downloads the release binary, so it needs
no Go. Either way works on either CI system.

GitHub Actions:

```yaml
- uses: actions/setup-dotnet@v6
  with:
    dotnet-version: 10.0.x
- uses: actions/setup-go@v7
  with:
    go-version: stable
    cache: false
# Builds the tool into ~/go/bin, which setup-go adds to PATH.
- run: go install github.com/almegdad/dotnet-vulncheck@latest
- run: dotnet vulncheck --output vulns.json --fail-on high
- uses: actions/upload-artifact@v7
  if: always()
  with:
    name: vulnerabilities
    path: vulns.json
```

Azure Pipelines (Linux agent):

```yaml
- task: UseDotNet@2
  inputs:
    version: 10.0.x
- task: NuGetAuthenticate@1
# Downloads the release binary and adds its folder to PATH for the next steps.
- script: |
    mkdir -p $(Agent.TempDirectory)/dotnet-vulncheck
    curl -fsSL https://github.com/almegdad/dotnet-vulncheck/releases/download/v0.1.3/dotnet-vulncheck_0.1.3_linux_amd64.tar.gz | tar -xz -C $(Agent.TempDirectory)/dotnet-vulncheck
    echo "##vso[task.prependpath]$(Agent.TempDirectory)/dotnet-vulncheck"
  displayName: Install dotnet-vulncheck
- script: dotnet vulncheck $(Build.SourcesDirectory) --output $(Build.ArtifactStagingDirectory)/vulns.json --fail-on high
  displayName: Check vulnerable packages
- publish: $(Build.ArtifactStagingDirectory)/vulns.json
  artifact: vulnerabilities
  condition: always()
```

Change the version in the download URL to upgrade.

## Private feeds

Vulnerability data comes from nuget.org's vulnerability database, not from
your private feed. If a private source fails with 401 during the lookup,
either:

- pass `--source https://api.nuget.org/v3/index.json` (add `--no-restore` if
  the restore also needs the private feed and you have already restored), or
- authenticate first: `NuGetAuthenticate@1` in Azure Pipelines, a
  `nuget.config` with credentials in GitHub Actions, or the Azure Artifacts
  credential provider locally.

`--nuget-config` is passed to the restore (`--configfile`) and the lookup
(`--config`) only when you set it.

## Limitations

- Runtime-specific targets (`net8.0/win-x64`) are ignored; the framework target
  has the same packages for this purpose.
- .NET 10 and later prune packages the framework already provides, so old
  `System.*` packages often disappear from the graph, and from the
  vulnerability list, after upgrading the target framework. That is expected.

## Alternatives

Other tools answer the same question in different ways:

| Tool | How it compares |
|------|-----------------|
| NuGet Audit (`dotnet restore`) | Built in. Warns about vulnerable packages, including transitive ones when `NuGetAuditMode` is `all` (the default for `net10.0` and later), but not which dependency brings them in. |
| `dotnet nuget why` | Built in. Shows the paths to one package per run, as text. |
| Visual Studio NuGet Package Manager | Shows "transitively referenced by" in a tooltip, so you hover over each vulnerable package one by one. Interactive only, so it cannot run in CI. |
| [NuGetTransitiveScanner](https://github.com/JackOulund/nuget-dependency-scanner) | dotnet tool that shows the full chain for each vulnerable package, with JSON and SARIF output. Looks up advisories itself (GitHub Advisory Database, OSS Index). |
| [Willow](https://github.com/Cellcote/willow) | dotnet tool for pruning package references. `willow why <package>` shows the paths to one package across a solution; `--vulnerable` checks packages against OSV.dev. |
| Snyk, JFrog Xray, GitHub Advanced Security | Commercial scanners that show how each vulnerable package is introduced. Need an account or a paid plan. |

dotnet-vulncheck reuses the .NET SDK's own vulnerability list, so its findings
match NuGet Audit and the restore warnings. It needs no account, token, or
.NET runtime of its own, and covers every finding in a solution in one run.

## Background

The first version was a tool I wrote by hand to clear a security scanner's
report, which listed vulnerable transitive packages without saying which
dependency to upgrade. I used it on real projects and to report fixes upstream,
for example
[microsoft/ApplicationInsights-Kubernetes#365](https://github.com/microsoft/ApplicationInsights-Kubernetes/issues/365).
This version is a rewrite of that tool, built with the help of GitHub Copilot.

## How it works

1. `dotnet --version` in the input's directory; SDK 8 or later is required.
2. `dotnet restore`, unless `--no-restore` is given.
3. One vulnerable-package list for the whole input:
   - SDK 10 and later: `dotnet package list --project <input> --no-restore ...`
   - SDK 8 and 9: `dotnet list <input> package ...`
4. For each project with vulnerable transitive packages:
   - find `project.assets.json` with `dotnet msbuild -getProperty:ProjectAssetsFile`
     (falling back to `obj/project.assets.json`);
   - build the resolved dependency graph for each target framework;
   - list the paths from the direct dependencies to each vulnerable package.

In `project.assets.json`, the versions a package lists for its dependencies are
the *requested minimums*, not what was resolved. Edges are linked by package
name to the single version NuGet resolved for that framework.

## Code layout

One package, one binary. The flow is `main → scan → dotnet / assets → graph → report`.

| File | What it does |
|------|--------------|
| `main.go` | Command-line options, help text, input resolution, exit codes. |
| `scan.go` | The scan flow: SDK check, restore, vulnerable list, per-project annotation. |
| `dotnet.go` | Runs `dotnet` commands and parses the SDK version and the vulnerable list. |
| `assets.go` | Reads `project.assets.json`. |
| `graph.go` | Builds the resolved dependency graph and finds the paths. |
| `report.go` | JSON report types and severity handling. |
| `summary.go` | The human-readable summary written to stderr. |

Each file has a matching `_test.go`. The shared test fixtures (a sample
`dotnet list` output and `project.assets.json`) are in `scan_test.go`.

## Testing

```sh
go test ./...                                   # unit tests, no .NET SDK needed
go build -o dotnet-vulncheck .
pwsh testdata/e2e.ps1 -Tool ./dotnet-vulncheck  # end-to-end, needs a .NET SDK
```

The end-to-end test scans `testdata/sample`, a solution with a project
reference and a known vulnerable transitive package, and checks the report.
CI runs it on Linux and Windows with SDK 8, 9 and 10.

## License

MIT. See [LICENSE](LICENSE).
