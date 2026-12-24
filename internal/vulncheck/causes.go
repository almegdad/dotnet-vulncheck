package vulncheck

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// rootCause is a package that brings in vulnerable packages, is vulnerable
// itself, or both.
type rootCause struct {
	name     string                    // "Name/Version"
	own      *uniquePackage            // the package itself; nil when it is not vulnerable
	bringsIn map[string]*uniquePackage // other vulnerable packages, by key
}

// rootCauses groups the vulnerable packages by the packages that bring them in,
// worst severity first, then largest group. A package with several causes counts
// for each of them, because fixing only one is not enough.
func rootCauses(r *Report) []*rootCause {
	byName := map[string]*rootCause{}
	for _, p := range r.uniquePackages() {
		for _, root := range p.roots {
			key := strings.ToLower(root)
			c := byName[key]
			if c == nil {
				c = &rootCause{name: root, bringsIn: map[string]*uniquePackage{}}
				byName[key] = c
			}
			if key == p.key() {
				c.own = p
			} else {
				c.bringsIn[p.key()] = p
			}
		}
	}

	causes := slices.Collect(maps.Values(byName))
	slices.SortFunc(causes, func(a, b *rootCause) int {
		return cmp.Or(
			cmp.Compare(b.worst(), a.worst()),
			cmp.Compare(b.size(), a.size()),
			cmp.Compare(b.ownSeverity(), a.ownSeverity()),
			cmp.Compare(a.name, b.name),
		)
	})
	return causes
}

func (c *rootCause) ownSeverity() severity {
	if c.own == nil {
		return severityNone
	}
	return highestOf(c.own.vulnerabilities)
}

func (c *rootCause) worst() severity {
	worst := c.ownSeverity()
	for _, p := range c.bringsIn {
		worst = max(worst, highestOf(p.vulnerabilities))
	}
	return worst
}

func (c *rootCause) size() int {
	if c.own != nil {
		return len(c.bringsIn) + 1
	}
	return len(c.bringsIn)
}

// printCauses writes a numbered list of what to fix first, with the reason and the
// fix. total is the number of vulnerable packages; the title says "all" only when the
// causes of all of them are known.
func printCauses(w io.Writer, causes []*rootCause, total int, style textStyle) {
	if len(causes) == 0 {
		return // no path could be read
	}
	explained := map[string]bool{}
	for _, c := range causes {
		if c.own != nil {
			explained[c.own.key()] = true
		}
		for key := range c.bringsIn {
			explained[key] = true
		}
	}
	subject := "1 package causes"
	if len(causes) > 1 {
		subject = fmt.Sprintf("%d packages cause", len(causes))
	}
	amount := fmt.Sprintf("all %d", total)
	if len(explained) < total {
		amount = fmt.Sprintf("%d of %d", len(explained), total)
	}
	printTitle(w, fmt.Sprintf("What to fix first (%s %s vulnerable ones)", subject, amount), style)
	for i, c := range causes {
		if i > 0 {
			fmt.Fprintln(w)
		}
		number := fmt.Sprintf("%*d.", len(fmt.Sprint(len(causes))), i+1) // " 1." when there are 10 or more
		indent := strings.Repeat(" ", len(number))
		fmt.Fprintf(w, "  %s %s (%s)\n", number, style.bold(strings.Replace(c.name, "/", " ", 1)), style.severity(c.worst()))
		fmt.Fprintf(w, "  %s %s %s\n", indent, style.dim("Why:"), c.why())
		fmt.Fprintf(w, "  %s %s %s\n", indent, style.dim("Fix:"), c.fix(style))
	}
}

func (c *rootCause) why() string {
	only := c.onlyBroughtIn()
	switch {
	case len(c.bringsIn) == 0:
		return "vulnerable itself"
	case c.own != nil && only != nil:
		return fmt.Sprintf("vulnerable itself, and brings in %s %s", only.id, only.version)
	case c.own != nil:
		return fmt.Sprintf("vulnerable itself, and brings in %d others", len(c.bringsIn))
	case only != nil:
		return fmt.Sprintf("brings in %s %s", only.id, only.version)
	default:
		return fmt.Sprintf("brings in %d vulnerable packages", len(c.bringsIn))
	}
}

// fix says what to do. A fixed version is about one package only, so whatever the
// package brings in has to be checked again after the upgrade.
func (c *rootCause) fix(style textStyle) string {
	const upgradeAndCheck = "upgrade it, then run this again"
	if c.own != nil {
		fixed, ok := c.own.fixText()
		switch {
		case ok && len(c.bringsIn) > 0:
			return fmt.Sprintf("upgrade to %s or later, then run this again", style.green(fixed))
		case ok:
			return fmt.Sprintf("upgrade to %s or later", style.green(fixed))
		case fixed == noFix:
			return "no fixed version yet, see the advisory for a workaround"
		default:
			return upgradeAndCheck
		}
	}

	if only := c.onlyBroughtIn(); only != nil {
		if fixed, ok := only.fixText(); ok {
			return fmt.Sprintf("upgrade it, or add %s %s yourself", only.id, style.green(fixed))
		}
		return upgradeAndCheck
	}
	for _, p := range c.bringsIn {
		if _, ok := p.fixText(); !ok {
			return upgradeAndCheck
		}
	}
	return "upgrade it, or add the fixed versions above yourself"
}

// onlyBroughtIn returns the package it brings in when there is exactly one.
func (c *rootCause) onlyBroughtIn() *uniquePackage {
	if len(c.bringsIn) == 1 {
		for _, p := range c.bringsIn {
			return p
		}
	}
	return nil
}
