package vulncheck

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

var errNoVulnerabilityData = errors.New("cannot confirm the result: nothing was found, but nuget.org was not checked for vulnerabilities\nhint: add --source https://api.nuget.org/v3/index.json")

// scan restores the input, lists vulnerable packages with the .NET SDK, and adds
// dependency paths to every vulnerable transitive package.
//
// It returns a nil report when there is no result to trust: nothing could be
// scanned, or nothing was found but the check was incomplete. A project whose
// paths cannot be computed is marked with an error in the report, the other
// projects are still processed, and all such failures are returned together.
func scan(ctx context.Context, opts options, logf func(string, ...any)) (*Report, error) {
	cli, err := newDotnet(ctx, workingDir(opts.input))
	if err != nil {
		return nil, err
	}
	logf("using .NET SDK %s", cli.sdk)

	if !opts.noRestore {
		logf("restoring %s", opts.input)
		if err := cli.restore(ctx, opts.input, opts.nugetConfig); err != nil {
			return nil, err
		}
	}

	logf("listing vulnerable packages")
	report, err := cli.listVulnerable(ctx, opts.input, opts.nugetConfig, opts.sources)
	if report == nil {
		return nil, err
	}
	if report.highestSeverity() == severityNone && !report.checkedNuGetOrg() {
		return nil, errNoVulnerabilityData
	}

	errs := []error{err} // errors.Join drops it when nil
	for i := range report.Projects {
		if project := &report.Projects[i]; project.hasVulnerabilities() {
			errs = append(errs, explain(ctx, cli, project, opts, logf))
		}
	}

	if !opts.noFixes && report.highestSeverity() != severityNone {
		logf("looking up fixed versions on api.osv.dev (--no-fixes to skip)")
		if err := report.addFixedVersions(ctx, http.DefaultClient, osvURL); err != nil {
			logf("warning: some fixed versions are unknown: %v", err)
		}
	}
	return report, errors.Join(errs...)
}

// explain applies the project's NuGetAuditSuppress and adds the dependency paths of
// its vulnerable packages. When the paths cannot be computed, the error is also
// written to the project in the report.
func explain(ctx context.Context, cli *dotnet, project *Project, opts options, logf func(string, ...any)) error {
	settings, err := cli.projectSettings(ctx, project.Path)
	if err != nil {
		logf("warning: cannot read the settings of %s, so NuGetAuditSuppress is not applied: %v", project.Path, err)
	}
	if !opts.includeSuppressed {
		project.ignore(settings.suppressed)
	}
	if !project.hasVulnerableTransitivePackages() {
		return nil
	}

	assets, err := readAssets(settings.assetsFile)
	if err == nil {
		err = annotate(project, assets, opts.maxPaths, logf)
	}
	if err != nil {
		project.Error = err.Error()
		return fmt.Errorf("%s: %w", project.Path, err)
	}
	return nil
}

// annotate fills TopLevelDependency and DependencyGraph for the vulnerable
// transitive packages of one project, using that project's assets file.
func annotate(project *Project, assets *assetsFile, maxPaths int, logf func(string, ...any)) error {
	var errs []error
	for i := range project.Frameworks {
		framework := &project.Frameworks[i]
		g, err := assets.graph(project.Path, framework.Framework)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		for j := range framework.TransitivePackages {
			pkg := &framework.TransitivePackages[j]
			if len(pkg.Vulnerabilities) == 0 {
				continue
			}

			node, ok := g.node(pkg.ID)
			if !ok {
				logf("warning: %s [%s]: %s is not in project.assets.json; restore may be out of date", project.Path, framework.Framework, pkg.ID)
				continue
			}
			if !strings.EqualFold(node, pkg.name()) {
				logf("warning: %s [%s]: project.assets.json has %s, dotnet reported %s; restore may be out of date", project.Path, framework.Framework, node, pkg.ResolvedVersion)
			}

			pkg.TopLevelDependency = g.topLevelDependencies(node)
			pkg.DependencyGraph = g.pathsTo(node, maxPaths)
			pkg.rootPackages = g.rootPackages(node)
			pkg.broughtInBy = nil
			for _, top := range pkg.TopLevelDependency {
				pkg.broughtInBy = append(pkg.broughtInBy, g.displayName(top))
			}
		}
	}
	return errors.Join(errs...)
}
