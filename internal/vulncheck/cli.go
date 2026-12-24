// Package vulncheck is the whole tool; main only calls Run.
package vulncheck

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
)

const (
	exitOK         = 0
	exitVulnerable = 1 // a vulnerability at or above --fail-on was found
	exitError      = 2
)

// Run runs the tool with the command-line arguments and returns the exit code.
// It writes the result to stdout: the summary and the --fail-on verdict.
// Progress, warnings and errors go to stderr, and the JSON report only to a file.
func Run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseOptions(args, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, errUsage):
		return exitError
	case err != nil:
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	if opts.version {
		fmt.Fprintln(stdout, version())
		return exitOK
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if opts.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.timeout)
		defer cancel()
	}

	// Progress is dimmed so that the result stands out; warnings are not.
	stderrStyle, restoreStderr := startColor(stderr)
	defer restoreStderr()
	logf := func(format string, a ...any) {
		line := printable(fmt.Sprintf(format, a...))
		if !strings.HasPrefix(line, "warning:") {
			line = stderrStyle.dim(line)
		}
		fmt.Fprintln(stderr, line)
	}

	report, scanErr := scan(ctx, opts, logf)
	if report == nil {
		fmt.Fprintln(stderr, "error:", stderrStyle.hints(printable(scanErr.Error())))
		return exitError
	}

	if opts.output != "" {
		if err := writeReport(report, opts.output); err != nil {
			fmt.Fprintln(stderr, "error: writing report:", err)
			return exitError
		}
		logf("report written to %s", opts.output)
	}
	style, restore := startColor(stdout)
	defer restore()
	printSummary(stdout, report, !opts.noFixes, style)

	if scanErr != nil {
		fmt.Fprintln(stderr, "error:", stderrStyle.hints(printable(scanErr.Error())))
		return exitError
	}
	if opts.failOn == severityNone {
		return exitOK
	}
	highest := report.highestSeverity()
	printVerdict(stdout, highest, opts.failOn, countPackages(report.ignoredPackages()), style)
	if highest >= opts.failOn {
		return exitVulnerable
	}
	return exitOK
}

// version returns the version recorded in the binary by "go install ...@vX.Y.Z",
// or by "go build" in a tagged git checkout.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return "unknown (development build)"
}
