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
		if opts.input, err = findInput(opts.input); err != nil {
			return err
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

// findInput returns the solution or project to scan in a directory. A single
// solution wins over project files next to it, which is common at repository roots;
// dotnet itself refuses that. It never guesses between several files.
func findInput(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var solutions, projects []string
	for _, e := range entries {
		switch ext := strings.ToLower(filepath.Ext(e.Name())); {
		case e.IsDir():
		case ext == ".sln" || ext == ".slnx":
			solutions = append(solutions, e.Name())
		case strings.HasSuffix(ext, "proj"):
			projects = append(projects, e.Name())
		}
	}

	found, kind := solutions, "solutions"
	if len(found) == 0 {
		found, kind = projects, "projects"
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("there is no solution or project in %s\nhint: go to the folder that has one, or add its path: dotnet vulncheck path/to/App.sln", dir)
	case 1:
		return filepath.Join(dir, found[0]), nil
	default:
		return "", fmt.Errorf("there are %d %s in %s: %s\nhint: choose one, for example: dotnet vulncheck \"%s\"", len(found), kind, dir, strings.Join(found, ", "), filepath.Join(dir, found[0]))
	}
}

// printUsage prints help in the style of the dotnet CLI, which the tool is usually run through.
func printUsage(fs *flag.FlagSet) {
	out := fs.Output()
	fmt.Fprintln(out, "Usage: dotnet vulncheck [<PROJECT | SOLUTION | DIRECTORY>] [options]")
	fmt.Fprintln(out, "\nFinds vulnerable NuGet packages, and shows which dependency brings each one in,")
	fmt.Fprintln(out, "which version fixes it, and what to fix first.")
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
	fmt.Fprintln(out, "\nExit codes: 0 ok, 1 vulnerabilities at or above --fail-on, 2 error or incomplete check.")
}
