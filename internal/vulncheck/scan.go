package vulncheck

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

var errNoVulnerabilityData = errors.New("cannot confirm the result: nothing was found, but nuget.org was not checked for vulnerabilities\nhint: add --source " + nugetOrgURL)

// scan restores the input, lists vulnerable packages with the .NET SDK, and adds
// dependency paths to every vulnerable transitive package.
//
// It returns a nil report when there is no result to trust: nothing could be
// scanned, or nothing was found but the check was incomplete. Findings after a failed
// restore are returned together with its error. A project whose
// paths cannot be computed is marked with an error in the report, the other
// projects are still processed, and all such failures are returned together.
func scan(ctx context.Context, opts options, logf func(string, ...any)) (*Report, error) {
	cli, err := newDotnet(ctx, workingDir(opts.input))
	if err != nil {
		return nil, err
	}
	logf("using .NET SDK %s", cli.sdk)

	var restoreErr error
	if !opts.noRestore {
		logf("restoring %s", opts.input)
		if restoreErr = cli.restore(ctx, opts.input, opts.nugetConfig); restoreErr != nil {
			if ctx.Err() != nil {
				return nil, restoreErr // stopped by the user or --timeout
			}
			logf("warning: the restore failed, trying with the packages that were restored before")
		}
	}

	logf("listing vulnerable packages")
	report, err := findVulnerable(ctx, cli, opts, logf)
	// Packages can be missing after a failed restore, so only findings count then.
	if restoreErr != nil && (report == nil || report.highestSeverity() == severityNone) {
		return nil, restoreErr
	}
	if report == nil {
		return nil, err
	}

	errs := []error{restoreErr, err} // errors.Join drops nil errors
	for i := range report.Projects {
		if project := &report.Projects[i]; project.hasVulnerabilities() {
			errs = append(errs, explain(ctx, cli, project, opts, logf))
		}
	}

	switch {
	case report.highestSeverity() == severityNone:
	case opts.noFixes:
		logf("not looking up fixed versions (--no-fixes)")
	default:
		logf("looking up fixed versions on api.osv.dev (--no-fixes to skip)")
		if err := report.addFixedVersions(ctx, http.DefaultClient, osvURL); err != nil {
			logf("warning: some fixed versions are unknown: %v", err)
		}
	}
	return report, errors.Join(errs...)
}

// findVulnerable lists the vulnerable packages. When the user's own package sources
// give no result to trust, for example because a private feed has no vulnerability
// data or needs a login, it checks nuget.org instead. Sources chosen with an option
// are never replaced.
func findVulnerable(ctx context.Context, cli *dotnet, opts options, logf func(string, ...any)) (*Report, error) {
	report, err := trusted(cli.listVulnerable(ctx, opts.input, opts.nugetConfig, opts.sources))
	if report != nil || len(opts.sources) > 0 || opts.nugetConfig != "" || ctx.Err() != nil {
		return report, err
	}

	logf("your package sources gave no vulnerability data, trying nuget.org instead")
	config, remove, configErr := nugetOrgAuditConfig()
	if configErr != nil {
		return nil, errors.Join(err, configErr)
	}
	defer remove()
	if report, fallbackErr := trusted(cli.listVulnerable(ctx, opts.input, config, nil)); report != nil {
		return report, fallbackErr
	}
	return nil, err // it says more about the user's setup than the second error
}

// trusted drops a report without findings when nuget.org was not checked, because
// that does not show that the packages are safe.
func trusted(report *Report, err error) (*Report, error) {
	if report != nil && report.highestSeverity() == severityNone && !report.checkedNuGetOrg() {
		return nil, errNoVulnerabilityData
	}
	return report, err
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
