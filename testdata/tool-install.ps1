# Checks that "dotnet tool install" works with the packages nuget/pack.ps1 makes for
# this machine. Needs .NET SDK 10 or later.
#
#   pwsh testdata/tool-install.ps1 -Tool ./dotnet-vulncheck
param([Parameter(Mandatory)][string]$Tool)

$ErrorActionPreference = 'Stop'
$Tool = (Get-Command $Tool).Source # also finds the .exe when the name has none
$os = if ($IsWindows) { 'win' } elseif ($IsMacOS) { 'osx' } else { 'linux' }
$rid = "$os-$([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLower())"
$dir = Join-Path ([IO.Path]::GetTempPath()) "dotnet-vulncheck-tool-$PID"
$path = $env:PATH

try {
	& (Join-Path $PSScriptRoot '../nuget/pack.ps1') -Version 0.0.1 -Binaries @{ $rid = $Tool } -Output "$dir/feed"
	Set-Content "$dir/nuget.config" '<configuration><packageSources><clear /><add key="feed" value="feed" /></packageSources></configuration>'
	dotnet tool install dotnet-vulncheck --version 0.0.1 --tool-path "$dir/bin" --configfile "$dir/nuget.config"
	if ($LASTEXITCODE -ne 0) { throw 'tool-install: dotnet tool install failed' }

	# Only the needed folders, so that another copy on this machine is not found first.
	$system = if ($IsWindows) { "$env:SystemRoot\System32" } else { '/usr/bin', '/bin' }
	$env:PATH = (@("$dir/bin", (Split-Path (Get-Command dotnet).Source)) + $system) -join [IO.Path]::PathSeparator
	$got = dotnet vulncheck --version
	if ($LASTEXITCODE -ne 0 -or $got -ne (& $Tool --version)) { throw "tool-install: the installed tool printed '$got'" }
	dotnet vulncheck --max-paths -1 2>$null
	if ($LASTEXITCODE -ne 2) { throw "tool-install: expected exit code 2 for a bad option, got $LASTEXITCODE" }
}
finally {
	$env:PATH = $path
	Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
Write-Host "tool-install passed for $rid"
exit 0 # not the 2 expected above, which CI would report as a failure
