# End-to-end check: runs dotnet-vulncheck on testdata/sample with whatever .NET SDK
# the sample's directory resolves to, and verifies the exit code and the paths.
#
#   pwsh testdata/e2e.ps1 -Tool ./dotnet-vulncheck
param([Parameter(Mandatory)][string]$Tool)

$ErrorActionPreference = 'Stop'
$sample = Join-Path $PSScriptRoot 'sample'
$report = Join-Path ([IO.Path]::GetTempPath()) "dotnet-vulncheck-e2e-$PID.json"

function Assert($condition, $message) {
	if (-not $condition) { throw "e2e: $message" }
}

& $Tool $sample --fail-on high --output $report
Assert ($LASTEXITCODE -eq 1) "expected exit code 1 (High vulnerabilities found), got $LASTEXITCODE"

# stdout has the summary and the verdict only: no JSON, no progress, no colors.
$stdout = (& $Tool $sample --no-restore --fail-on high 2>$null) -join "`n"
Assert ($LASTEXITCODE -eq 1) "expected exit code 1 without --output, got $LASTEXITCODE"
Assert ($stdout -match 'Fix these first \(1 cause, 2 vulnerable packages\)\n-+\n') "the summary is missing from stdout: $stdout"
Assert ($stdout.EndsWith('failed: found High vulnerabilities (--fail-on high)')) "the verdict is not the last line: $stdout"
Assert ($stdout -notmatch '"projects"|listing vulnerable|\x1b') "stdout has JSON, progress or color codes: $stdout"

# An advisory suppressed in Lib only: ignored there, still reported in App.
$env:E2E_SUPPRESS = 'true'
$stdout = (& $Tool $sample --no-restore) -join "`n"
$all = (& $Tool $sample --no-restore --include-suppressed 2>$null) -join "`n"
$env:E2E_SUPPRESS = $null
Assert ($stdout -match 'Vulnerable packages \(2 unique, 3 in total\)') "the ignored finding was counted: $stdout"
Assert ($stdout -match 'Ignored by NuGetAuditSuppress \(1\)\n-+\n  Lib\.csproj \[net8\.0\]:\n    - System\.Net\.Http 4\.3\.0 \(High\): GHSA-7jgj-8wvc-jh57') "the ignored finding is not listed: $stdout"

Assert ($all -match 'Vulnerable packages \(2 unique, 4 in total\)' -and $all -notmatch 'Ignored by') "--include-suppressed did not count the suppressed finding: $all"
Assert ($all -match 'brought in by Lib \(project\)') "the project reference is not marked: $all"

# Needs api.osv.dev.
$fixes = (& $Tool $sample --no-restore --fail-on high) -join "`n"
Assert ($LASTEXITCODE -eq 1) "expected exit code 1 with the fixed versions, got $LASTEXITCODE"
Assert ($fixes -match 'Fixed versions \(2\)' -and $fixes -match 'System\.Net\.Http +transitive +4\.3\.0 +4\.3\.4 ') "the fixed versions are wrong: $fixes"
$fixes = (& $Tool $sample --no-restore --no-fixes) -join "`n"
Assert ($fixes -notmatch 'Fixed versions') "--no-fixes did not leave out the fixed versions: $fixes"

# A source without vulnerability data must not look like a clean result.
$feed = Join-Path ([IO.Path]::GetTempPath()) "dotnet-vulncheck-feed-$PID"
New-Item -ItemType Directory $feed | Out-Null
& $Tool $sample --no-restore --source $feed | Out-Null
$code = $LASTEXITCODE
Remove-Item $feed
Assert ($code -eq 2) "expected exit code 2 for a source without vulnerability data, got $code"

$projects = (Get-Content $report -Raw | ConvertFrom-Json).projects
Remove-Item $report

Assert (-not ($projects | Where-Object error)) "a project reported an error: $(($projects | Where-Object error).error)"

function Find($project, $package) {
	$p = $projects | Where-Object { $_.path -match "[\\/]$project\.csproj$" }
	Assert $p "$project.csproj is missing from the report"
	$pkg = $p.frameworks.transitivePackages | Where-Object id -eq $package
	Assert $pkg "$package is missing from $project.csproj"
	$pkg
}

$app = Find 'App' 'System.Net.Http'
Assert (($app.topLevelDependency -join ',') -eq 'Lib/1.0.0') "App: topLevelDependency is '$($app.topLevelDependency)'"
$path = $app.dependencyGraph[0] -join ' > '
Assert ($path -eq 'Lib/1.0.0 > NETStandard.Library/1.6.1 > System.Net.Http/4.3.0') "App: first path is '$path'"

$lib = Find 'Lib' 'System.Net.Http'
Assert (($lib.topLevelDependency -join ',') -eq 'NETStandard.Library/1.6.1') "Lib: topLevelDependency is '$($lib.topLevelDependency)'"

Push-Location $sample
$sdk = dotnet --version
Pop-Location
Write-Host "e2e passed with .NET SDK $sdk"
