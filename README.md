# dotnet-vulncheck

[![CI](https://github.com/almegdad/dotnet-vulncheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/almegdad/dotnet-vulncheck/actions/workflows/ci.yml)

Finds vulnerable NuGet packages in your .NET solution, shows **which dependency brings
each one in**, and tells you **what to fix first**.

![dotnet vulncheck output: the vulnerable packages of each project, the versions that fix them, and what to fix first](docs/screenshot.png)

<details>
<summary>The same output as text</summary>

```text
> dotnet vulncheck
using .NET SDK 11.0.100
restoring C:\src\Shop\Shop.slnx
listing vulnerable packages
looking up fixed versions on api.osv.dev (--no-fixes to skip)

Vulnerable packages (8 in 2 projects)
-------------------------------------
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

1. [Install it](#install): one file, no account needed.
2. In your solution's folder, run:

   ```shell
   dotnet vulncheck
   ```

3. Read the last section, **What to fix first**. It lists the few packages that cause
   the findings, why, and how to fix each one.

## Fix what it finds

1. Upgrade the packages under "What to fix first", starting with number 1.
2. Run `dotnet vulncheck` again. A new version can still bring in other vulnerable
   packages, so check instead of assuming.
3. If no newer version solves it, add the vulnerable package to your project yourself,
   with the version under "Fixed in". Then test your application: the package that
   brings it in may not expect that version.

For example, `Serilog.AspNetCore` above has no vulnerability of its own, but it brings
in `System.Text.Json` 8.0.0, which has. If upgrading Serilog.AspNetCore does not solve
it, add this to the project that uses it:

```xml
<PackageReference Include="System.Text.Json" Version="8.0.5" />
```

If "Fixed in" says `none yet`, open the advisory and look for a workaround, or replace
the package. If you accept the risk for now,
[ignore the advisory](#ignoring-a-vulnerability); it stays listed.

<details>
<summary>What the words in the output mean</summary>

| Output | Meaning |
|---|---|
| `direct dependency`, `direct` | Your project references the package itself. |
| `transitive` | Another package brings it in. |
| `both` | One project references it, and another package brings it in too. |
| `brought in by MailKit/4.7.1.1` | It is there because of MailKit, so try upgrading MailKit. |
| `brought in by Shop.Infrastructure (project)` | It comes through another project of yours. Look under that project. |
| `8 in 2 projects` | 8 different packages. One that is in both projects is listed twice, but counts once. |
| `none yet` | At least one advisory has no fixed version. |
| `unknown` | The lookup of the fixed version failed, or its data does not match NuGet's. |

"What to fix first" is sorted by the worst severity, then by the number of vulnerable
packages behind each cause. A package with several causes counts for each of them. The
section is left out when it would not be shorter than the list of findings.

</details>

## Why use it

Your build or security scanner says something like this:

```text
warning NU1903: Package 'System.Text.Json' 8.0.0 has a known high severity vulnerability
```

But your projects never mention `System.Text.Json`. It is a **transitive** package: one
of your packages needs it, perhaps several levels down. The warning does not say which
one, so you do not know what to upgrade. This tool shows it for every finding at once.

It uses the same vulnerability data as the dotnet commands, so it does not find more. It
helps with what comes next.

<details>
<summary>Do I need this, or are the dotnet commands enough?</summary>

| | dotnet commands | dotnet-vulncheck |
|---|---|---|
| Find vulnerable packages | Yes | Yes, the same ones |
| Which dependency brings each one in | `dotnet nuget why`, one package at a time | Shown for every package |
| What to fix first | You work it out | A short list, worst first |
| Which version fixes it | On the advisory's page; `dotnet package update --vulnerable` upgrades for you | Shown for every package |
| Fail a build by severity | NuGet Audit settings, with warnings as errors | `--fail-on high` |
| Your sources have no vulnerability data | Looks like a clean result | Checks nuget.org instead, or reports an error |
| Support | Microsoft, already installed | One maintainer, a separate download |

**Use it** when a solution has many transitive findings, or a security scanner gave you
a long list.

**You do not need it** for a small project with mostly direct dependencies.
`dotnet restore` already warns about those.

**It is not a complete security check.** It covers known vulnerabilities in NuGet
packages, not your own code, containers or secrets.

</details>

<details>
<summary>Compare with NuGet Audit, <code>dotnet nuget why</code>, Visual Studio and other tools</summary>

| Tool | How it compares |
|------|-----------------|
| NuGet Audit (`dotnet restore`) | Built in. Warns about vulnerable packages, including transitive ones when `NuGetAuditMode` is `all` (the default for `net10.0` and later), but not which dependency brings them in. |
| `dotnet nuget why` | Built in. Shows the paths to one package per run, as text. |
| Visual Studio NuGet Package Manager | Shows "Transitively referenced version … by …" in a tooltip, so you hover over each vulnerable package one by one. Interactive only, so it cannot run in CI. |
| [NuGetTransitiveScanner](https://github.com/JackOulund/nuget-dependency-scanner) | dotnet tool that shows the full chain for each vulnerable package, with JSON and SARIF output. Looks up advisories itself (GitHub Advisory Database, OSS Index). |
| [Willow](https://github.com/Cellcote/willow) | dotnet tool for pruning package references. `willow why <package>` shows the paths to one package across a solution; `--vulnerable` checks packages against OSV.dev. |
| Snyk, JFrog Xray, GitHub Advanced Security | Commercial scanners that show how each vulnerable package is introduced. Need an account or a paid plan. |

</details>

## Background

The first version was a tool I wrote by hand to clear a security scanner's report, which
listed vulnerable transitive packages without saying which dependency to upgrade. I used
it on real projects and to report fixes upstream, for example
[microsoft/ApplicationInsights-Kubernetes#365](https://github.com/microsoft/ApplicationInsights-Kubernetes/issues/365).
This version is a rewrite of that tool, built with the help of AI assistants.

## Install

You need .NET SDK 8 or later.

**Download:** get the archive for Windows, Linux or macOS from the
[latest release](https://github.com/almegdad/dotnet-vulncheck/releases/latest), extract
it, and put `dotnet-vulncheck` (`dotnet-vulncheck.exe` on Windows) in a folder on your
`PATH`.

**Or with Go:**

```shell
go install github.com/almegdad/dotnet-vulncheck@latest
```

To update, repeat either step. `dotnet vulncheck --version` shows the installed version.

<details>
<summary>Checksums, blocked downloads, and SDK versions</summary>

- `checksums.txt` in the release has the SHA-256 of each file.
- The binaries are not code-signed, so security software may warn about them or block
  them. If macOS blocks the file, run `xattr -d com.apple.quarantine dotnet-vulncheck`.
- The tool uses the SDK that the repository's `global.json` selects, as your builds do.
  If that SDK is not installed, `dotnet vulncheck` fails before the tool starts.
- The .NET CLI runs any `dotnet-<name>` program on `PATH` as `dotnet <name>`, so
  `dotnet vulncheck` and `dotnet-vulncheck` are the same.

</details>

## Usage

```text
dotnet vulncheck [<PROJECT | SOLUTION | DIRECTORY>] [options]
```

```shell
dotnet vulncheck                                  # the solution in this folder
dotnet vulncheck src/MyApp.sln --fail-on high     # fail a build on serious findings
dotnet vulncheck --output vulns.json              # also write a JSON report
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--fail-on <severity>` | `none` | Exit with code 1 if a vulnerability of this severity or higher is found: `none`, `low`, `moderate`, `high`, `critical`. |
| `--output <file>` | none | Also write a JSON report, with the full dependency paths, to this file. |
| `--no-restore` | off | Skip `dotnet restore`. The packages must already be restored. |
| `--no-fixes` | off | Do not look up which versions fix the vulnerable packages. |
| `--include-suppressed` | off | Treat advisories in `NuGetAuditSuppress` like any others. |
| `--source <url>` | from NuGet.config | Package source for the vulnerability check. Repeatable. |
| `--nuget-config <file>` | the repository's own | NuGet.config for the restore and the vulnerability check. |
| `--max-paths <int>` | `5` | Dependency paths kept per direct dependency, shortest first. `0` keeps all, which can take very long in a large solution. |
| `--timeout <duration>` | none | Stop after this duration, e.g. `10m`. |
| `--version` | | Show the tool version and exit. |

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | The check is complete, and nothing is at or above `--fail-on`. |
| 1 | The check is complete, and something is at or above `--fail-on`. |
| 2 | Error, or the check is incomplete. Findings are still shown when there are any. |

<details>
<summary>Folders, colors, and incomplete results</summary>

**Folders.** A single solution in the folder is used, even with project files next to it.
With several solutions, the tool lists them and asks you to choose one.

**Output.** The summary goes to stdout; progress, warnings and errors go to stderr. In a
terminal, severities have colors, and the word `advisory` is a link: Ctrl+click it
(Cmd+click on macOS). Redirected output has no colors or links, and setting the
`NO_COLOR` environment variable turns them off.

**Incomplete results.** The exit code is 2, so a build cannot pass by mistake, when:

- the restore fails. The tool then checks the packages that were restored before.
- dotnet cannot check one of the projects, for example one that uses `packages.config`.
- the dependency paths of a project cannot be read. The JSON report has an `error` field
  for that project.

An unknown severity counts as critical.

</details>

## What it connects to

| Service | When | What is sent |
|---|---|---|
| Your own package sources | For the restore and the check | The same as `dotnet restore` and `dotnet package list --vulnerable` |
| nuget.org | When your sources have no vulnerability data or need a login | Nothing about your packages: NuGet downloads the public list and compares it on your computer |
| [OSV](https://osv.dev), a free service run by Google | When something is found, to look up the fixed versions | Only advisory IDs, such as `GHSA-7jgj-8wvc-jh57`. `--no-fixes` turns it off |

There is no telemetry. If the OSV lookup fails or takes more than 5 seconds, the
findings and the exit code stay the same. The lookup respects `HTTPS_PROXY`.

## Private feeds

It normally just works. When your private feed has no vulnerability data or asks for a
login during the check, the tool uses nuget.org and says so.

- **The restore still needs your feed.** Sign in first: `NuGetAuthenticate@1` in Azure
  Pipelines, credentials in `nuget.config` on GitHub Actions, or the Azure Artifacts
  credential provider on your computer. If the packages are already restored, add
  `--no-restore`.
- **With SDK 8,** add `--source https://api.nuget.org/v3/index.json` yourself. NuGet then
  asks nuget.org about your packages by name, private ones included, so the tool does not
  do that on its own.
- **To always use nuget.org** for the check, add it to `auditSources` in your NuGet.config
  (SDK 9 or later).
- **Sources you choose** with `--source` or `--nuget-config` are never replaced.

If nothing is found and nuget.org could not be checked, the tool reports an error instead
of a clean result.

## Ignoring a vulnerability

If you accept a risk, list the advisory in the project file, or in
`Directory.Build.props` for all projects. NuGet Audit uses the same setting, so one entry
silences both:

```xml
<ItemGroup>
  <!-- Why it is safe to ignore, and until when. -->
  <NuGetAuditSuppress Include="https://github.com/advisories/GHSA-7jgj-8wvc-jh57" />
</ItemGroup>
```

Ignored findings do not count for `--fail-on`, but the summary always lists them. To
count them too, add `--include-suppressed`.

## CI, scripts and AI agents

Use the JSON report and the exit code. The text of the summary can change between
versions.

```shell
dotnet vulncheck --output vulns.json --fail-on high
```

- Exit code 0 or 1: the report is complete. 2: it can be incomplete or missing.
- To fix a finding, upgrade the packages in `topLevelDependency`, or reference the package
  itself with the version in `fixedVersion`. Then run the command again.

<details>
<summary>JSON report format</summary>

The report is the JSON from `dotnet package list --vulnerable --include-transitive
--format json --output-version 1`, with these fields added:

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

| Field | On | Meaning |
|---|---|---|
| `topLevelDependency` | Transitive packages | The project's direct dependencies that bring the package in. |
| `dependencyGraph` | Transitive packages | The paths from those dependencies to the package, shortest first, at most `--max-paths` for each. |
| `fixedVersion` | All vulnerable packages | The closest later version that none of its advisories affect. Empty: no fix yet. Missing: unknown, or `--no-fixes`. |
| `ignored` | Vulnerabilities | `true` when the advisory is in `NuGetAuditSuppress`. |
| `error` | Projects | Why the dependency paths could not be read. |

</details>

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
    curl -fsSL https://github.com/almegdad/dotnet-vulncheck/releases/download/v0.7.0/dotnet-vulncheck_0.7.0_linux_amd64.tar.gz | tar -xz -C $(Agent.TempDirectory)/dotnet-vulncheck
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

## Limitations

- On macOS, the tests run on Apple silicon only. The builds for Intel Macs and Windows on
  ARM have not been tested.
- .NET 10 and later leave out packages that the framework already provides, so old
  `System.*` packages often disappear from the results after you upgrade the target
  framework. That is expected.
- Runtime-specific targets, such as `net8.0/win-x64`, are not checked separately.

## Contributing

<details>
<summary>How it works</summary>

1. `dotnet --version` in the input's directory; SDK 8 or later is required.
2. `dotnet restore`, unless `--no-restore` is given. NuGet Audit is off for this
   restore only, so that treating warnings as errors does not stop the scan.
3. One vulnerable-package list for the whole input:
   - SDK 10 and later: `dotnet package list --project <input> --no-restore ...`
   - SDK 8 and 9: `dotnet list <input> package ...`

   If your sources give no result to trust, the list runs once more with a temporary
   NuGet.config that has nuget.org as an audit source only.
4. For each project with vulnerable packages, ask `dotnet msbuild` for the location
   of `project.assets.json` (falling back to `obj/project.assets.json`) and for the
   advisories in `NuGetAuditSuppress`.
5. For each project with vulnerable transitive packages:
   - build the resolved dependency graph for each target framework;
   - list the paths from the direct dependencies to each vulnerable package.

In `project.assets.json`, the versions a package lists for its dependencies are the
*requested minimums*, not what was resolved. Edges are linked by package name to the
single version NuGet resolved for that framework.

</details>

<details>
<summary>Code layout</summary>

You need Go 1.27 or later. There are no third-party modules. `main.go` only starts the
tool; the code is one package in `internal/vulncheck`:

| File | What it does |
|------|--------------|
| `cli.go` | Runs the tool, prints errors, and returns the exit code. |
| `options.go` | Command-line options, help text, and finding the solution. |
| `scan.go` | The steps of a scan. |
| `dotnet.go` | Runs `dotnet` commands and reads their output. |
| `assets.go`, `graph.go` | Read `project.assets.json` and find the dependency paths. |
| `report.go` | The JSON report and the severities. |
| `packages.go` | The vulnerable packages, each listed once. |
| `fixes.go`, `nugetversion.go` | Look up the fixed versions on OSV and compare versions. |
| `causes.go` | "What to fix first". |
| `summary.go`, `color.go` | Print the summary, with colors in a terminal. |

</details>

<details>
<summary>Testing</summary>

```sh
go test ./...                                   # unit tests, no .NET SDK needed
go build -o dotnet-vulncheck .
pwsh testdata/e2e.ps1 -Tool ./dotnet-vulncheck  # end-to-end, needs a .NET SDK
```

The end-to-end test scans `testdata/sample`, also with a private feed that asks for a
login and after a failed restore. `testdata/tool-install.ps1` checks the
`dotnet tool install` packages that `nuget/pack.ps1` builds, and needs SDK 10 or later.

CI runs the tests on Linux and Windows with SDK 8, 9, 10 and 11, and on macOS with SDK 11.

</details>

## License

MIT. See [LICENSE](LICENSE).
