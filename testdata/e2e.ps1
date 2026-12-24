# End-to-end check: runs dotnet-vulncheck on testdata/sample with whatever .NET SDK
# the sample's directory resolves to, and verifies the exit code and the paths.
#
#   pwsh testdata/e2e.ps1 -Tool ./dotnet-vulncheck
param([Parameter(Mandatory)][string]$Tool)

$ErrorActionPreference = 'Stop'
$sample = Join-Path $PSScriptRoot 'sample'
$report = Join-Path ([IO.Path]::GetTempPath()) "dotnet-vulncheck-e2e-$PID.json"

function Assert($condition, $message) {
	if ($condition) { return }
	# GitHub shows this on the run's page, also without the log.
	if ($env:GITHUB_ACTIONS) { Write-Host "::error::$($message -replace '%', '%25' -replace "`r" -replace "`n", '%0A')" }
	throw "e2e: $message"
}

& $Tool $sample --fail-on high --output $report
Assert ($LASTEXITCODE -eq 1) "expected exit code 1 (High vulnerabilities found), got $LASTEXITCODE"

# stdout has the summary and the verdict only: no JSON, no progress, no colors.
$stdout = (& $Tool $sample --no-restore --fail-on high 2>$null) -join "`n"
Assert ($LASTEXITCODE -eq 1) "expected exit code 1 without --output, got $LASTEXITCODE"
Assert ($stdout -match 'What to fix first \(1 package causes all 2 vulnerable ones\)\n-+\n') "the summary is missing from stdout: $stdout"
Assert ($stdout.EndsWith('failed: found High vulnerabilities (--fail-on high)')) "the verdict is not the last line: $stdout"
Assert ($stdout -notmatch '"projects"|listing vulnerable|\x1b') "stdout has JSON, progress or color codes: $stdout"

# An advisory suppressed in Lib only: ignored there, still reported in App. This also
# restores, because a newer SDK could take the suppression from there and hide it.
$env:E2E_SUPPRESS = 'true'
$stdout = (& $Tool $sample) -join "`n"
$all = (& $Tool $sample --no-restore --include-suppressed 2>$null) -join "`n"
$env:E2E_SUPPRESS = $null
Assert ($stdout -match 'Vulnerable packages \(2 in 2 projects\)' -and $stdout -match 'Lib\.csproj \[net8\.0\] \(1 transitive\)') "the ignored finding was counted: $stdout"
Assert ($stdout -match 'Ignored by NuGetAuditSuppress \(1\)\n-+\n  Lib\.csproj \[net8\.0\]:\n    - System\.Net\.Http 4\.3\.0 \(High\): GHSA-7jgj-8wvc-jh57') "the ignored finding is not listed: $stdout"

Assert ($all -match 'Lib\.csproj \[net8\.0\] \(2 transitive\)' -and $all -notmatch 'Ignored by') "--include-suppressed did not count the suppressed finding: $all"
Assert ($all -match 'brought in by Lib \(project\)') "the project reference is not marked: $all"

# Needs api.osv.dev.
$fixes = (& $Tool $sample --no-restore --fail-on high) -join "`n"
Assert ($LASTEXITCODE -eq 1) "expected exit code 1 with the fixed versions, got $LASTEXITCODE"
Assert ($fixes -match 'Fixed versions \(2\)' -and $fixes -match 'System\.Net\.Http +transitive +4\.3\.0 +4\.3\.4 ') "the fixed versions are wrong: $fixes"
$fixes = (& $Tool $sample --no-restore --no-fixes) -join "`n"
Assert ($fixes -match 'Fixed versions \(not looked up\)' -and $fixes -match 'System\.Net\.Http +transitive +4\.3\.0 +- ') "--no-fixes: the table is wrong: $fixes"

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

# A copy of the sample whose own package sources cannot show vulnerabilities. The
# tool must use nuget.org instead, except on SDK 8, where it must report an error.
$copy = Join-Path ([IO.Path]::GetTempPath()) "dotnet-vulncheck-copy-$PID"
$log = "$copy/log.txt"
Copy-Item $sample $copy -Recurse
function Set-Source($attributes) {
	Set-Content "$copy/nuget.config" "<configuration><packageSources><clear /><add key=`"own`" $attributes /></packageSources></configuration>"
}
function Assert-Fallback($name) {
	$stdout = (& $Tool $copy --no-restore 2>$log) -join "`n"
	$code = $LASTEXITCODE
	$details = "exit code $code`n$stdout`n$(Get-Content $log -Raw)"
	Assert ((Get-Content $log -Raw) -match 'trying nuget\.org instead') "${name}: no fallback: $details"
	if ($sdk -like '8.*') {
		Assert ($code -eq 2 -and -not $stdout) "${name}: SDK 8 must report an error: $details"
		Assert ($name -notmatch 'login' -or $details -match 'error: a package source needs a login') "${name}: the error does not say so: $details"
	} else {
		Assert ($code -eq 0 -and $stdout -match 'Vulnerable packages \(2 in 2 projects\)') "${name}: wrong result: $details"
	}
}
try {
	& $Tool $copy --no-fixes *> $log
	Assert ($LASTEXITCODE -eq 0) "the copy of the sample does not work: $(Get-Content $log -Raw)"

	New-Item -ItemType Directory "$copy/empty" | Out-Null
	Set-Source 'value="empty"'
	Assert-Fallback 'source without vulnerability data'

	# A private feed that asks for a login.
	$port = Get-Random -Minimum 20000 -Maximum 40000
	$server = Start-ThreadJob -ArgumentList $port {
		$listener = [Net.HttpListener]::new()
		$listener.Prefixes.Add("http://localhost:$($args[0])/")
		$listener.Start()
		try {
			while ($true) {
				$next = $listener.GetContextAsync()
				while (-not $next.Wait(100)) { } # a blocking call could not be stopped
				$response = $next.Result.Response
				$response.StatusCode = 401
				$response.Close()
			}
		} finally {
			$listener.Close()
		}
	}
	try {
		$status = 0
		for ($i = 0; $i -lt 50 -and $status -ne 401; $i++) {
			Start-Sleep -Milliseconds 100
			try { $status = [int](Invoke-WebRequest "http://localhost:$port/" -SkipHttpErrorCheck).StatusCode } catch { }
		}
		Assert ($status -eq 401) "the test server does not work: $(Receive-Job $server 2>&1)"
		Set-Source "value=`"http://localhost:$port/v3/index.json`" allowInsecureConnections=`"true`""
		Assert-Fallback 'source that needs a login'
	} finally {
		Stop-Job $server -ErrorAction SilentlyContinue
	}

	# A failed restore: the findings are shown, but the exit code says it is incomplete.
	Set-Source 'value="empty"'
	$lib = "$copy/Lib/Lib.csproj"
	(Get-Content $lib -Raw).Replace('</Project>', '<ItemGroup><PackageReference Include="DotnetVulncheck.Missing" Version="1.0.0" /></ItemGroup></Project>') | Set-Content $lib
	$stdout = (& $Tool $copy 2>$log) -join "`n"
	$details = "exit code $LASTEXITCODE`n$stdout`n$(Get-Content $log -Raw)"
	Assert ($LASTEXITCODE -eq 2 -and (Get-Content $log -Raw) -match 'error: the restore failed') "failed restore: $details"
	Assert ($sdk -like '8.*' -or $stdout -match 'System\.Net\.Http 4\.3\.0') "failed restore: the findings are missing: $details"
} finally {
	Remove-Item -Recurse -Force $copy -ErrorAction SilentlyContinue
}
Write-Host "e2e passed with .NET SDK $sdk"
exit 0 # not the 2 expected above, which CI would report as a failure
