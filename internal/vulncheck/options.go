package vulncheck

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// errUsage means the flag package has already reported the problem.
var errUsage = errors.New("invalid usage")

type options struct {
	input             string
	includeSuppressed bool
	noFixes           bool
	output            string
	nugetConfig       string
	sources           []string
	noRestore         bool
	maxPaths          int
	failOn            severity
	timeout           time.Duration
	version           bool
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opts options
	var failOn string
	flags := newFlagSet(&opts, &failOn, stderr)

	paths, err := parseArgs(flags, args)
	if err != nil || opts.version {
		return opts, err
	}
	switch len(paths) {
	case 0:
		opts.input = "."
	case 1:
		opts.input = paths[0]
	default:
		return opts, fmt.Errorf("only one project, solution, or directory can be given, got: %s", strings.Join(paths, " "))
	}

	severity, ok := parseSeverity(failOn)
	if !ok {
		return opts, fmt.Errorf("invalid --fail-on value %q", failOn)
	}
	opts.failOn = severity
	if opts.maxPaths < 0 {
		return opts, fmt.Errorf("--max-paths must be 0 or more")
	}
	return opts, opts.resolvePaths()
}

func newFlagSet(opts *options, failOn *string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("dotnet-vulncheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.output, "output", "", "also write a JSON report, with the full dependency paths, to this `file`")
	fs.StringVar(&opts.nugetConfig, "nuget-config", "", "NuGet.config `file` to use for restore and the vulnerability lookup (default: the repository's own)")
	fs.Func("source", "package source `url` used for the vulnerability lookup; repeatable (e.g. https://api.nuget.org/v3/index.json)", func(s string) error {
		opts.sources = append(opts.sources, s)
		return nil
	})
	fs.BoolVar(&opts.noRestore, "no-restore", false, "skip 'dotnet restore'; project.assets.json files must already exist")
	fs.IntVar(&opts.maxPaths, "max-paths", 5, "maximum dependency paths shown per top-level dependency, shortest first; 0 shows all")
	fs.StringVar(failOn, "fail-on", "none", "exit with code 1 if a vulnerability of this `severity` or higher is found: none, low, moderate, high, critical")
	fs.BoolVar(&opts.noFixes, "no-fixes", false, "do not look up which versions fix the vulnerable packages; the lookup sends only advisory IDs to api.osv.dev")
	fs.BoolVar(&opts.includeSuppressed, "include-suppressed", false, "treat advisories in NuGetAuditSuppress like any others")
	fs.DurationVar(&opts.timeout, "timeout", 0, "stop after this `duration`, e.g. 10m; 0 means no limit")
	fs.BoolVar(&opts.version, "version", false, "show the tool version and exit")
	fs.Usage = func() { printUsage(fs) }
	return fs
}

// parseArgs returns the arguments that are not options. Like dotnet commands, it
// accepts them before or after the options.
func parseArgs(flags *flag.FlagSet, args []string) ([]string, error) {
	var paths []string
	for {
		if err := flags.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage
		}
		if flags.NArg() == 0 {
			return paths, nil
		}
		paths = append(paths, flags.Arg(0))
		args = flags.Args()[1:]
	}
}

// resolvePaths makes the paths absolute, because dotnet commands run in the input's
// directory, and checks that they exist.
func (opts *options) resolvePaths() error {
	var err error
	if opts.input, err = filepath.Abs(opts.input); err != nil {
		return err
	}
	info, err := os.Stat(opts.input)
	if err != nil {
		return fmt.Errorf("input %s does not exist", opts.input)
	}
	if info.IsDir() {
		if sln, ok := onlySolution(opts.input); ok {
			opts.input = sln
		}
	}
	if opts.nugetConfig != "" {
		if opts.nugetConfig, err = filepath.Abs(opts.nugetConfig); err != nil {
			return err
		}
		if _, err := os.Stat(opts.nugetConfig); err != nil {
			return fmt.Errorf("NuGet config %s does not exist", opts.nugetConfig)
		}
	}
	return nil
}

// onlySolution returns the directory's solution file when there is exactly one.
// dotnet itself refuses a directory that also holds a project file, which is
// common at repository roots (for example a build project next to the solution).
// Any other layout is left for dotnet to resolve or report.
func onlySolution(dir string) (string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	var found []string
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if !e.IsDir() && (ext == ".sln" || ext == ".slnx") {
			found = append(found, filepath.Join(dir, e.Name()))
		}
	}
	if len(found) != 1 {
		return "", false
	}
	return found[0], true
}

// printUsage prints help in the style of the dotnet CLI, which the tool is usually run through.
func printUsage(fs *flag.FlagSet) {
	out := fs.Output()
	fmt.Fprintln(out, "Usage: dotnet vulncheck [<PROJECT | SOLUTION | DIRECTORY>] [options]")
	fmt.Fprintln(out, "\nLists vulnerable NuGet packages and, for each vulnerable transitive package,")
	fmt.Fprintln(out, "the direct dependency that brings it in and the paths down to it.")
	fmt.Fprintln(out, "\nArguments:")
	fmt.Fprintln(out, "  <PROJECT | SOLUTION | DIRECTORY>")
	fmt.Fprintln(out, "      project or solution file, or a directory that contains one (default: current directory);")
	fmt.Fprintln(out, "      a directory with exactly one solution file uses that solution")
	fmt.Fprintln(out, "\nOptions:")
	fs.VisitAll(func(f *flag.Flag) {
		name, usage := flag.UnquoteUsage(f)
		line := "  --" + f.Name
		if name != "" {
			line += " <" + name + ">"
		}
		fmt.Fprintf(out, "%s\n      %s", line, usage)
		switch f.DefValue {
		case "", "0", "0s", "false":
		default:
			fmt.Fprintf(out, " (default %s)", f.DefValue)
		}
		fmt.Fprintln(out)
	})
	fmt.Fprintln(out, "\nExit codes: 0 ok, 1 vulnerabilities at or above --fail-on, 2 error.")
}
