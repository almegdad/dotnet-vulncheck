package vulncheck

import (
	"io"
	"net/url"
	"os"
	"strings"
)

const (
	ansiBold      = "\x1b[1m"
	ansiDim       = "\x1b[2m"
	ansiRed       = "\x1b[31m"
	ansiGreen     = "\x1b[32m"
	ansiYellow    = "\x1b[33m"
	ansiBrightRed = "\x1b[91m"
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

func greenText(text string, color bool) string {
	if !color {
		return text
	}
	return ansiGreen + text + ansiReset
}

// boldHints makes the lines that start with "hint:" bold, because they say what to do.
func boldHints(text string, color bool) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "hint:") {
			lines[i] = boldText(line, color)
		}
	}
	return strings.Join(lines, "\n")
}

func boldText(text string, color bool) string {
	if !color {
		return text
	}
	return ansiBold + text + ansiReset
}

func dimText(text string, color bool) string {
	if !color {
		return text
	}
	return ansiDim + text + ansiReset
}

// linkText makes text a clickable link in terminals that support it. The caller
// must check the address with isSafeLink.
func linkText(text, address string) string {
	return "\x1b]8;;" + address + "\x1b\\" + text + "\x1b]8;;\x1b\\"
}

// isSafeLink accepts only https addresses of printable ASCII characters, so that
// an address can never send its own escape codes to the terminal.
func isSafeLink(address string) bool {
	if strings.ContainsFunc(address, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Host != ""
}
