# Builds the packages for "dotnet tool install dotnet-vulncheck": one small package
# that lists the platforms, and one with the binary for each platform. The .NET SDK
# (10 or later) downloads only the one it needs.
#
#   pwsh nuget/pack.ps1 -Version 0.6.0 -Binaries @{ 'win-x64' = 'path/to/dotnet-vulncheck.exe' } -Output dist
param(
	[Parameter(Mandatory)][string]$Version,
	[Parameter(Mandatory)][hashtable]$Binaries,
	[Parameter(Mandatory)][string]$Output
)

$ErrorActionPreference = 'Stop'
$id = 'dotnet-vulncheck'
$root = Split-Path $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) "$id-pack-$PID"
New-Item -ItemType Directory -Force $Output | Out-Null
$Output = (Resolve-Path $Output).Path

function Pack($packageId, $type, $settings, $folder, $binary) {
	$dir = Join-Path $work $packageId
	$content = New-Item -ItemType Directory -Force (Join-Path $dir "tools/$folder")
	Set-Content (Join-Path $content 'DotnetToolSettings.xml') $settings
	if ($binary) { Copy-Item $binary (Join-Path $content (Split-Path $binary -Leaf)) }
	$files = (Get-ChildItem $content | ForEach-Object { "    <file src=`"tools/$folder/$($_.Name)`" target=`"tools/$folder/$($_.Name)`" />" }) -join "`n"
	Copy-Item (Join-Path $root 'README.md'), (Join-Path $PSScriptRoot 'pack.csproj') $dir
	Set-Content (Join-Path $dir 'package.nuspec') @"
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>$packageId</id>
    <version>$Version</version>
    <authors>Almegdad Abdallah</authors>
    <description>Finds vulnerable NuGet packages in a .NET solution and shows which direct dependency brings each one in.</description>
    <license type="expression">MIT</license>
    <readme>README.md</readme>
    <projectUrl>https://github.com/almegdad/dotnet-vulncheck</projectUrl>
    <repository type="git" url="https://github.com/almegdad/dotnet-vulncheck" />
    <tags>nuget vulnerability security transitive dependencies audit</tags>
    <packageTypes><packageType name="$type" /></packageTypes>
  </metadata>
  <files>
    <file src="README.md" target="/" />
$files
  </files>
</package>
"@
	dotnet pack (Join-Path $dir 'pack.csproj') --output $Output -p:NuspecFile=package.nuspec -p:PackageVersion=$Version --nologo --verbosity quiet
	if ($LASTEXITCODE -ne 0) { throw "packing $packageId failed" }
}

try {
	$rids = $Binaries.Keys | Sort-Object
	# Not "any" for the binaries: on Apple silicon and Windows on ARM, the SDK takes that
	# for an old .NET version and downloads an x64 launcher that is not needed.
	foreach ($rid in $rids) {
		$binary = $Binaries[$rid]
		Pack "$id.$rid" 'DotnetToolRidPackage' @"
<DotNetCliTool Version="2">
  <Commands><Command Name="$id" EntryPoint="$(Split-Path $binary -Leaf)" Runner="executable" /></Commands>
</DotNetCliTool>
"@ "net10.0/$rid" $binary
	}
	Pack $id 'DotnetTool' @"
<DotNetCliTool Version="2">
  <Commands><Command Name="$id" /></Commands>
  <RuntimeIdentifierPackages>
$(($rids | ForEach-Object { "    <RuntimeIdentifierPackage RuntimeIdentifier=`"$_`" Id=`"$id.$_`" />" }) -join "`n")
  </RuntimeIdentifierPackages>
</DotNetCliTool>
"@ 'any/any'
}
finally {
	Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
