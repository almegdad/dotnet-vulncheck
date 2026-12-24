package main

import (
	"io"
	"os"
)

const (
	ansiBrightRed = "\x1b[91m"
	ansiRed       = "\x1b[31m"
	ansiYellow    = "\x1b[33m"
	ansiReset     = "\x1b[0m"
)

// startColor reports whether w can show colors, and returns a function that puts
// the terminal back as it was. Only a terminal gets colors, so escape codes never
// end up in files, pipes or CI logs. See https://no-color.org for NO_COLOR.
func startColor(w io.Writer) (color bool, restore func()) {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false, func() {}
	}
	return enableTerminalColor(f)
}

// severityText returns the severity's name, in bright red for critical, red for
// high and yellow for moderate. The name is always there, so color is never the
// only sign.
func severityText(s severity, color bool) string {
	switch {
	case color && s == severityCritical:
		return ansiBrightRed + s.String() + ansiReset
	case color && s == severityHigh:
		return ansiRed + s.String() + ansiReset
	case color && s == severityModerate:
		return ansiYellow + s.String() + ansiReset
	default:
		return s.String()
	}
}
