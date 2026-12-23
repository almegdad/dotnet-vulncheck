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
