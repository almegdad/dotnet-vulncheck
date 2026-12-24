package vulncheck

import (
	"io"
	"net/url"
	"os"
	"strings"
	"unicode"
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

// textStyle adds colors and bold text when it is true, and returns text unchanged
// when it is false.
type textStyle bool

// startColor reports whether w can show colors, and returns a function that puts
// the terminal back as it was. Only a terminal gets colors, so escape codes never
// end up in files, pipes or CI logs. See https://no-color.org for NO_COLOR.
func startColor(w io.Writer) (style textStyle, restore func()) {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false, func() {}
	}
	enabled, restore := enableTerminalColor(f)
	return textStyle(enabled), restore
}

// severity returns the severity's name, in bright red for critical, red for high and
// yellow for moderate. The name is always there, so color is never the only sign.
func (style textStyle) severity(s severity) string {
	switch s {
	case severityCritical:
		return style.wrap(ansiBrightRed, s.String())
	case severityHigh:
		return style.wrap(ansiRed, s.String())
	case severityModerate:
		return style.wrap(ansiYellow, s.String())
	default:
		return s.String()
	}
}

func (style textStyle) green(text string) string { return style.wrap(ansiGreen, text) }
func (style textStyle) bold(text string) string  { return style.wrap(ansiBold, text) }
func (style textStyle) dim(text string) string   { return style.wrap(ansiDim, text) }

func (style textStyle) wrap(code, text string) string {
	if !style {
		return text
	}
	return code + text + ansiReset
}

// hints makes the lines that start with "hint:" bold, because they say what to do.
func (style textStyle) hints(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "hint:") {
			lines[i] = style.bold(line)
		}
	}
	return strings.Join(lines, "\n")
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

// printable removes control characters except new lines and tabs, so that text from
// projects, packages and dotnet cannot send escape codes to the terminal.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, text)
}
