// Command dotnet-vulncheck reports vulnerable NuGet packages in a .NET solution or
// project and, for every vulnerable transitive package, shows which top-level
// dependency brings it in and through which dependency paths.
//
// It runs "dotnet list package --vulnerable --include-transitive" and adds the
// missing "why" part from each project's project.assets.json.
package main

import (
	"os"

	"github.com/almegdad/dotnet-vulncheck/internal/vulncheck"
)

func main() {
	os.Exit(vulncheck.Run(os.Args[1:], os.Stdout, os.Stderr))
}
