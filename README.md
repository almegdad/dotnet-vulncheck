# dotnet-vulncheck

[![CI](https://github.com/almegdad/dotnet-vulncheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/almegdad/dotnet-vulncheck/actions/workflows/ci.yml)

Finds vulnerable NuGet packages in a .NET solution and, for every vulnerable
**transitive** package, tells you **which of your direct dependencies brings it
in**, so you know what to upgrade.

![dotnet vulncheck output: each vulnerable package in each project, with its severity in color and the direct dependency that brings it in, then the versions that fix them, and what to fix first](docs/screenshot.png)

<details>
<summary>The same output as text</summary>

```text
> dotnet vulncheck
using .NET SDK 11.0.100
restoring C:\src\Shop\Shop.slnx
listing vulnerable packages
looking up fixed versions on api.osv.dev (--no-fixes to skip)

Vulnerable packages (8 unique, 15 in total)
-------------------------------------------
  Shop.Api.csproj [net8.0] (8 transitive):
    - Azure.Identity 1.7.0 (High): brought in by Shop.Infrastructure (project)
    - Microsoft.Data.SqlClient 5.1.1 (High): brought in by Shop.Infrastructure (project)
    - System.Security.Cryptography.Pkcs 8.0.0 (High): brought in by Shop.Infrastructure (project)
    - System.Text.Json 8.0.0 (High): brought in by Serilog.AspNetCore/8.0.0, Shop.Infrastructure (project)
    - MailKit 4.7.1.1 (Moderate): brought in by Shop.Infrastructure (project)
    - Microsoft.IdentityModel.JsonWebTokens 6.24.0 (Moderate): brought in by Shop.Infrastructure (project)
    - MimeKit 4.7.1 (Moderate): brought in by Shop.Infrastructure (project)
    - System.IdentityModel.Tokens.Jwt 6.24.0 (Moderate): brought in by Shop.Infrastructure (project)

  Shop.Infrastructure.csproj [net8.0] (2 direct, 5 transitive):
    - Microsoft.Data.SqlClient 5.1.1 (High): direct dependency
    - Azure.Identity 1.7.0 (High): brought in by Microsoft.Data.SqlClient/5.1.1
    - System.Security.Cryptography.Pkcs 8.0.0 (High): brought in by MailKit/4.7.1.1
    - MailKit 4.7.1.1 (Moderate): direct dependency
    - Microsoft.IdentityModel.JsonWebTokens 6.24.0 (Moderate): brought in by Microsoft.Data.SqlClient/5.1.1
    - MimeKit 4.7.1 (Moderate): brought in by MailKit/4.7.1.1
    - System.IdentityModel.Tokens.Jwt 6.24.0 (Moderate): brought in by Microsoft.Data.SqlClient/5.1.1

Fixed versions (8)
------------------
  Package                                Dependency  Version  Fixed in  Severity
  Azure.Identity                         transitive  1.7.0    1.11.4    High
  Microsoft.Data.SqlClient               direct      5.1.1    5.1.3     High
  System.Security.Cryptography.Pkcs      transitive  8.0.0    8.0.2     High
  System.Text.Json                       transitive  8.0.0    8.0.5     High
  MailKit                                direct      4.7.1.1  4.16.0    Moderate
  Microsoft.IdentityModel.JsonWebTokens  transitive  6.24.0   6.34.0    Moderate
  MimeKit                                transitive  4.7.1    4.15.1    Moderate
  System.IdentityModel.Tokens.Jwt        transitive  6.24.0   6.34.0    Moderate

What to fix first (3 packages cause all 8 vulnerable ones)
----------------------------------------------------------
  1. Microsoft.Data.SqlClient 5.1.1 (High)
     Why: vulnerable itself, and brings in 4 others
     Fix: upgrade to 5.1.3 or later, then run this again

  2. MailKit 4.7.1.1 (High)
     Why: vulnerable itself, and brings in 2 others
     Fix: upgrade to 4.16.0 or later, then run this again

  3. Serilog.AspNetCore 8.0.0 (High)
     Why: brings in System.Text.Json 8.0.0
     Fix: upgrade it, or add System.Text.Json 8.0.5 yourself
```

</details>

## Quick start

1. Download the [latest release](https://github.com/almegdad/dotnet-vulncheck/releases/latest)
   and put it on your `PATH` ([other ways to install](#install)).
2. In your solution's folder, run:

   ```shell
   dotnet vulncheck
   ```

3. Go to "What to fix first" at the end. It lists the few packages behind the findings,
   worst severity first, with why each one is there and how to fix it.

The list above it shows every finding. For example:

```text
MimeKit 4.7.1 (Moderate): brought in by MailKit/4.7.1.1
```

*MimeKit is vulnerable, and it is there because of MailKit, so try upgrading
MailKit.* "direct dependency" means you reference the vulnerable package
yourself.

"Fixed versions" shows which version of each package solves its vulnerabilities, and
whether you reference it yourself (`direct`), other packages bring it in
(`transitive`), or `both`. To fail a CI build on serious findings, add `--fail-on high`.

> **What it sends:** to find the fixed versions, the tool asks
> [OSV](https://osv.dev), a free service run by Google. It sends only the IDs of the
> advisories it found, never package or project names. Add `--no-fixes` to turn
> this off.

## Fix what it finds

1. Upgrade the packages under "What to fix first". On newer SDKs,
   `dotnet package update --vulnerable` can upgrade the vulnerable packages you
   reference yourself.
2. Run `dotnet vulncheck` again. A new version of a package can still
   bring in other vulnerable packages, so check instead of assuming.
3. If a package has no newer version that solves it, reference the vulnerable
   package directly in your project, with the version under "Fixed in". Then test:
   the package that brings it in may not expect that version.

For example, `Serilog.AspNetCore` above has no vulnerability of its own, but it brings
in `System.Text.Json` 8.0.0, which has. If upgrading Serilog.AspNetCore does not
solve it, add this to the project that uses it:

```xml
<PackageReference Include="System.Text.Json" Version="8.0.5" />
```

If "Fixed in" says `none yet`, open the advisory and look for a workaround, or
replace the package. If you accept the risk for now,
[ignore the advisory](#ignoring-a-vulnerability); it stays listed.

## Background

The first version was a tool I wrote by hand to clear a security scanner's
report, which listed vulnerable transitive packages without saying which
dependency to upgrade. I used it on real projects and to report fixes upstream,
for example
[microsoft/ApplicationInsights-Kubernetes#365](https://github.com/microsoft/ApplicationInsights-Kubernetes/issues/365).
This version is a rewrite of that tool, built with the help of GitHub Copilot.

## Why use it

- **Shows the cause.** `dotnet restore` warnings and `dotnet package list
  --vulnerable` say what is vulnerable, not which dependency brings it in.
- **Shows where to start.** Many findings often come from a few packages, so the
  summary ends with those.
- **One run for the whole solution.** `dotnet nuget why` shows the path for one
  package at a time.
- **Same data as NuGet Audit.** No account, no token, no separate database.
- **Ready for CI.** JSON report with the full dependency paths, and exit codes.

<details>
<summary>Do I need this, or are the dotnet commands enough?</summary>

It does not find more vulnerabilities: it uses the same data as the dotnet
commands. It helps with what comes next.

| | dotnet commands | dotnet-vulncheck |
|---|---|---|
| Find vulnerable packages | Yes | Yes, the same ones |
| Which dependency brings each one in | `dotnet nuget why`, one package at a time | Shown for every package |
| Where to start | You work it out | A short list, worst first |
| Which version fixes it | On the advisory's page; `dotnet package update --vulnerable` upgrades for you | Shown for every package |
| Fail a build by severity | NuGet Audit settings, with warnings as errors | `--fail-on high` |
| nuget.org was not checked | Looks like a clean result | An error |
| Support | Microsoft, already installed | One maintainer, a separate download |

**Use it** when a solution has many transitive findings, or a security scanner
gave you a long list and you need to know what to upgrade first.

**You do not need it** for a small project with mostly direct dependencies.
`dotnet restore` already warns about those.

**It is not a complete security check.** It covers known vulnerabilities in NuGet
packages, not your own code, containers or secrets.

</details>

<details>
<summary>The problem in detail</summary>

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

</details>

## Install

Needs .NET SDK 8.0 or later.

**Release binary** (Windows, Linux, macOS; x64 and arm64): download the archive
from the [latest release](https://github.com/almegdad/dotnet-vulncheck/releases/latest),
extract it, and put `dotnet-vulncheck` (`dotnet-vulncheck.exe` on Windows) in a
folder on your `PATH`.

**With Go:**

```shell
go install github.com/almegdad/dotnet-vulncheck@latest
```

To update, repeat either step. `dotnet vulncheck --version` shows the installed
version.

<details>
<summary>Checksums, macOS, building from source, and how <code>dotnet vulncheck</code> works</summary>

- `checksums.txt` in the release has the SHA-256 of each archive.
- The binaries are not code-signed. If macOS blocks the downloaded file, run
  `xattr -d com.apple.quarantine dotnet-vulncheck`.
- To build from source, run `go build .`.
- The .NET CLI runs any `dotnet-<name>` executable on `PATH` as `dotnet <name>`,
  so `dotnet vulncheck` and `dotnet-vulncheck` both work.
- It is a plain executable, so `dotnet tool install` is not needed.

</details>

<details>
<summary>Requirements in detail</summary>

- .NET SDK 8.0 or later.
- The SDK selected by the repository's `global.json` is used, the same one its
  own builds use. If that SDK is not installed, `dotnet vulncheck` fails
  before the tool starts, because the dotnet host resolves the SDK first;
  `dotnet-vulncheck` then reports the same error with exit code 2.
- Go 1.27 or later to build. No third-party Go modules.

</details>

## Usage

```text
dotnet vulncheck [<PROJECT | SOLUTION | DIRECTORY>] [options]
```

```shell
dotnet vulncheck
dotnet vulncheck src/MyApp.sln --fail-on high
dotnet vulncheck --output vulns.json
dotnet vulncheck --no-restore --source https://api.nuget.org/v3/index.json
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--fail-on <severity>` | `none` | Exit with code 1 if a vulnerability of this severity or higher is found: `none`, `low`, `moderate`, `high`, `critical`. |
| `--no-fixes` | off | Do not look up which versions fix the vulnerable packages. |
| `--include-suppressed` | off | Treat advisories in `NuGetAuditSuppress` like any others. |
| `--output <file>` | none | Also write a JSON report, with the full dependency paths, to this file. |
| `--no-restore` | off | Skip `dotnet restore`. `project.assets.json` files must already exist. |
| `--nuget-config <file>` | repository's own | NuGet.config used for the restore and the vulnerability lookup. |
| `--source <url>` | from NuGet.config | Package source for the vulnerability lookup. Repeatable. |
| `--max-paths <int>` | `5` | Dependency paths kept per direct dependency, shortest first. `0` keeps all. |
| `--timeout <duration>` | none | Stop after this duration, e.g. `10m`. |
| `--version` | | Show the tool version and exit. |

<details>
<summary>More about paths, output and colors</summary>

Like other dotnet commands, it uses the solution or project in the current
directory when no path is given. A directory with exactly one solution file
uses that solution, even if a project file sits next to it (dotnet itself
refuses that layout).

Options can come before or after the path, and single-dash forms
(`-fail-on`) work too.

The summary goes to stdout, so `dotnet vulncheck > result.txt` saves it. Progress,
warnings, and errors go to stderr. The JSON report is written only with
`--output`.

"What to fix first" looks past your own projects to the first NuGet package on each
path, and counts each vulnerable package once for the whole solution. Packages are
sorted by the worst severity, their own or one they bring in, then by how many
vulnerable packages are behind them. A package
with several causes counts for each of them. If the paths of a package could not be
read, the title does not count it. The section is left out when it would
not be shorter than the list.

In a terminal, the summary shows critical severities in bright red, high in red,
and moderate in yellow. The word `advisory` after a severity is a link: Ctrl+click
it (Cmd+click on macOS) to read about the vulnerability. The versions that fix a package are green.
Redirected output has no colors or links, and setting the `NO_COLOR` environment
variable turns them off. The JSON report is never colored.

</details>

<details>
<summary>How the fixed versions are found, and what is sent</summary>

"Fixed in" is the closest later version that none of the package's advisories
affect. For example, for a package at 14.0.0 with fixes in 15.1.4 and 16.3.0 it is
15.1.4. It is about that package only, not about the packages it brings in.

- `none yet`: at least one of the advisories has no fixed version.
- `unknown`: the lookup failed, or its data does not match NuGet's. A warning says
  why when the lookup failed.

The tool asks `api.osv.dev` for each advisory, and sends only the ID, such as
`GHSA-7jgj-8wvc-jh57`. It is the only service the tool itself connects to, and only
when something was found. All lookups together stop after 5 seconds. `HTTPS_PROXY` is respected. A failed lookup
never changes the findings or the exit code. If your network blocks the service, add
`--no-fixes` to avoid the wait.

</details>

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan completed; nothing at or above `--fail-on`. |
| 1 | Scan completed; vulnerabilities at or above `--fail-on` were found. |
| 2 | Error: bad options, restore failed, `dotnet` failed, and so on. |

With `--fail-on`, the last line says why the command passed or failed, for
example `failed: found High vulnerabilities (--fail-on high)`. Errors end with
`error:` and the reason.

<details>
<summary>When a scan is incomplete</summary>

If the dependency paths of one project cannot be computed (for example, its
assets file is missing), the scan continues. That project gets an `error`
field in the report, its findings are still listed, and the exit code is 2.

If `dotnet` cannot check one of the projects (for example, one that uses
`packages.config`), the findings of the others are still reported, and the exit
code is 2.

An unrecognized severity from NuGet is treated as critical, so `--fail-on`
fails closed.

</details>

<details>
<summary>JSON report format</summary>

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

- `fixedVersion`: on every vulnerable package, unless `--no-fixes` is given. An empty
  text means there is no fixed version yet. It is left out when it is unknown.

The vulnerability data is the same as NuGet Audit's. Suppressed advisories stay in
the report, with `"ignored": true`.

</details>

## Ignoring a vulnerability

If you have accepted a risk, list the advisory in the project file, or in
`Directory.Build.props` for all projects. NuGet Audit uses the same setting, so
one entry silences both:

```xml
<ItemGroup>
  <!-- Why it is safe to ignore, and until when. -->
  <NuGetAuditSuppress Include="https://github.com/advisories/GHSA-7jgj-8wvc-jh57" />
</ItemGroup>
```

Ignored findings do not count for `--fail-on`, but the summary always lists them.
Other advisories for the same package are still reported.

To check everything, whatever the project files ignore, add
`--include-suppressed`. Then they count like any other finding.

## Use it from another tool

Run it with `--output` and read the JSON file. That works from any language:

```shell
dotnet vulncheck --output vulns.json
```

Exit code 0 means the scan is complete. With 2, the report can be incomplete or
missing. Use the JSON report instead of the summary, whose text can change between
versions. The format is under [Exit codes](#exit-codes).

## CI examples

A build agent starts without dotnet-vulncheck, so each pipeline installs it
first and then runs `dotnet vulncheck`. The GitHub Actions example builds it
with Go; the Azure Pipelines example downloads the release binary, so it needs
no Go. Either way works on either CI system.

<details>
<summary>GitHub Actions</summary>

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

</details>

<details>
<summary>Azure Pipelines (Linux agent)</summary>

```yaml
- task: UseDotNet@2
  inputs:
    version: 10.0.x
- task: NuGetAuthenticate@1
# Downloads the release binary and adds its folder to PATH for the next steps.
- script: |
    mkdir -p $(Agent.TempDirectory)/dotnet-vulncheck
    curl -fsSL https://github.com/almegdad/dotnet-vulncheck/releases/download/v0.6.1/dotnet-vulncheck_0.6.1_linux_amd64.tar.gz | tar -xz -C $(Agent.TempDirectory)/dotnet-vulncheck
    echo "##vso[task.prependpath]$(Agent.TempDirectory)/dotnet-vulncheck"
  displayName: Install dotnet-vulncheck
- script: dotnet vulncheck $(Build.SourcesDirectory) --output $(Build.ArtifactStagingDirectory)/vulns.json --fail-on high
  displayName: Check vulnerable packages
- publish: $(Build.ArtifactStagingDirectory)/vulns.json
  artifact: vulnerabilities
  condition: always()
```

Change the version in the download URL to upgrade.

</details>

## Private feeds

Vulnerability data comes from nuget.org's vulnerability database, not from
your private feed. If a private source fails with 401 during the lookup,
either:

- pass `--source https://api.nuget.org/v3/index.json` (add `--no-restore` if
  the restore also needs the private feed and you have already restored), or
- authenticate first: `NuGetAuthenticate@1` in Azure Pipelines, a
  `nuget.config` with credentials in GitHub Actions, or the Azure Artifacts
  credential provider locally.

If nothing is found and nuget.org (`api.nuget.org`) was not one of the sources
checked, the tool cannot tell "no vulnerabilities" from "no vulnerability data",
so it exits with code 2 instead of reporting a clean result. Pass the `--source`
above, or add nuget.org to `auditSources` in NuGet.config (SDK 9 or later).

`--nuget-config` is passed to the restore (`--configfile`) and the lookup
(`--config`) only when you set it.

## Limitations

- On macOS, the tests run on Apple silicon only. The build for Intel Macs has not been
  tested.
- Runtime-specific targets (`net8.0/win-x64`) are ignored; the framework target
  has the same packages for this purpose.
- .NET 10 and later prune packages the framework already provides, so old
  `System.*` packages often disappear from the graph, and from the
  vulnerability list, after upgrading the target framework. That is expected.

## Alternatives

<details>
<summary>Compare with NuGet Audit, <code>dotnet nuget why</code>, Visual Studio and other tools</summary>

Other tools answer the same question in different ways:

| Tool | How it compares |
|------|-----------------|
| NuGet Audit (`dotnet restore`) | Built in. Warns about vulnerable packages, including transitive ones when `NuGetAuditMode` is `all` (the default for `net10.0` and later), but not which dependency brings them in. |
| `dotnet nuget why` | Built in. Shows the paths to one package per run, as text. |
| Visual Studio NuGet Package Manager | Shows "Transitively referenced version … by …" in a tooltip, so you hover over each vulnerable package one by one. Interactive only, so it cannot run in CI. |
| [NuGetTransitiveScanner](https://github.com/JackOulund/nuget-dependency-scanner) | dotnet tool that shows the full chain for each vulnerable package, with JSON and SARIF output. Looks up advisories itself (GitHub Advisory Database, OSS Index). |
| [Willow](https://github.com/Cellcote/willow) | dotnet tool for pruning package references. `willow why <package>` shows the paths to one package across a solution; `--vulnerable` checks packages against OSV.dev. |
| Snyk, JFrog Xray, GitHub Advanced Security | Commercial scanners that show how each vulnerable package is introduced. Need an account or a paid plan. |

dotnet-vulncheck reuses the .NET SDK's own vulnerability list, the same data
NuGet Audit uses. It needs no account, token, or .NET runtime of its own, and
covers every finding in a solution in one run.

</details>

## Contributing

<details>
<summary>How it works</summary>

1. `dotnet --version` in the input's directory; SDK 8 or later is required.
2. `dotnet restore`, unless `--no-restore` is given. NuGet Audit is off for this
   restore only, so that treating warnings as errors does not stop the scan.
3. One vulnerable-package list for the whole input:
   - SDK 10 and later: `dotnet package list --project <input> --no-restore ...`
   - SDK 8 and 9: `dotnet list <input> package ...`
4. For each project with vulnerable packages, ask `dotnet msbuild` for the location
   of `project.assets.json` (falling back to `obj/project.assets.json`) and for the
   advisories in `NuGetAuditSuppress`.
5. For each project with vulnerable transitive packages:
   - build the resolved dependency graph for each target framework;
   - list the paths from the direct dependencies to each vulnerable package.

In `project.assets.json`, the versions a package lists for its dependencies are
the *requested minimums*, not what was resolved. Edges are linked by package
name to the single version NuGet resolved for that framework.

</details>

<details>
<summary>Code layout</summary>

`main.go` only starts the tool. The code is one package in `internal/vulncheck`, and the
flow is `cli → scan → dotnet / assets → graph → report`.

| File | What it does |
|------|--------------|
| `cli.go` | Command-line options, help text, input resolution, exit codes. |
| `scan.go` | The scan flow: SDK check, restore, vulnerable list, per-project annotation. |
| `dotnet.go` | Runs `dotnet` commands and parses the SDK version and the vulnerable list. |
| `assets.go` | Reads `project.assets.json`. |
| `graph.go` | Builds the resolved dependency graph and finds the paths. |
| `report.go` | JSON report types and severity handling. |
| `fixes.go` | Looks up the fixed versions on OSV. |
| `nugetversion.go` | Parses and compares NuGet versions. |
| `summary.go` | The human-readable summary and the `--fail-on` verdict. |
| `color.go` | Colors, bold titles and links, and when to use them. `color_windows.go` and `color_other.go` detect the terminal. |

Each file has a matching `_test.go`, except the two platform files, which
`color_test.go` covers. The shared test fixtures (a sample
`dotnet list` output and `project.assets.json`) are in `scan_test.go`.

</details>

<details>
<summary>Testing</summary>

```sh
go test ./...                                   # unit tests, no .NET SDK needed
go build -o dotnet-vulncheck .
pwsh testdata/e2e.ps1 -Tool ./dotnet-vulncheck  # end-to-end, needs a .NET SDK
```

`testdata/tool-install.ps1` checks the `dotnet tool install` packages that
`nuget/pack.ps1` builds. It needs SDK 10 or later.

The end-to-end test scans `testdata/sample`, a solution with a project
reference and a known vulnerable transitive package, and checks the report.
CI runs it on Linux and Windows with SDK 8, 9, 10 and 11, and on macOS with SDK 11.

</details>

## License

MIT. See [LICENSE](LICENSE).
