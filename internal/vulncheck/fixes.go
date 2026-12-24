package vulncheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	osvURL          = "https://api.osv.dev/v1/vulns/"
	osvTimeout      = 5 * time.Second // for all lookups together
	osvParallel     = 8
	osvMaxBodyBytes = 5 << 20
)

// Only identifiers in this form are sent to OSV, never package or project names.
var advisoryIDPattern = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)

// advisory is the part of an OSV record that this tool reads.
// See https://ossf.github.io/osv-schema/.
type advisory struct {
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// affectedRange is a range of vulnerable versions. fixed is the first version after
// it that is not vulnerable, or empty when there is none.
type affectedRange struct {
	introduced   nugetVersion
	fixed        string
	lastAffected string
}

// addFixedVersions looks up the advisories of all vulnerable packages and sets
// FixedVersion where the answer is known. Packages without it are unknown, and the
// error says why. The findings themselves never depend on this lookup.
func (r *Report) addFixedVersions(ctx context.Context, client *http.Client, baseURL string) error {
	packages := r.uniquePackages()
	advisories, err := fetchAdvisories(ctx, client, baseURL, packages)
	for _, p := range packages {
		if fixed, ok := p.fixedVersion(advisories); ok {
			for _, pkg := range p.packages {
				pkg.FixedVersion = &fixed
			}
		}
	}
	return err
}

// fixedVersion returns the closest later version that none of the package's
// advisories affect, or "" when there is no such version yet. ok is false when
// that cannot be told, because an advisory is missing or does not match.
func (p *uniquePackage) fixedVersion(advisories map[string]*advisory) (fixed string, ok bool) {
	version, ok := parseNuGetVersion(p.version)
	if !ok {
		return "", false
	}
	var all []affectedRange
	for _, v := range p.vulnerabilities {
		a := advisories[advisoryID(v.AdvisoryURL)]
		if a == nil {
			return "", false
		}
		ranges, ok := a.ranges(p.id)
		if !ok {
			return "", false
		}
		if _, affected := findRange(ranges, version); !affected {
			return "", false // OSV and NuGet disagree, so do not guess
		}
		all = append(all, ranges...)
	}

	// The fix for one advisory can still be affected by another. This ends because
	// every step moves to a later version.
	for {
		r, affected := findRange(all, version)
		if !affected {
			return fixed, true
		}
		if r.fixed == "" {
			return "", true
		}
		fixed = r.fixed
		version, _ = parseNuGetVersion(fixed) // checked in ranges
	}
}

// noFix is shown when an advisory has no fixed version.
const noFix = "none yet"

// fixText returns the version that fixes the package and true, or why there is none.
func (p *uniquePackage) fixText() (string, bool) {
	switch fixed := p.packages[0].FixedVersion; {
	case fixed == nil:
		return "unknown", false
	case *fixed == "":
		return noFix, false
	default:
		return *fixed, true
	}
}

// ranges returns the affected version ranges of a NuGet package. ok is false when
// there are none or one cannot be understood.
func (a *advisory) ranges(id string) (ranges []affectedRange, ok bool) {
	for _, affected := range a.Affected {
		if affected.Package.Ecosystem != "NuGet" || !strings.EqualFold(affected.Package.Name, id) {
			continue
		}
		for _, r := range affected.Ranges {
			open := false // whether the last range still needs its end
			for _, event := range r.Events {
				switch {
				case event.Introduced != "":
					introduced, ok := parseNuGetVersion(event.Introduced)
					if !ok || open {
						return nil, false
					}
					if event.Introduced == "0" {
						introduced.prerelease = []string{"0"} // before every version
					}
					ranges = append(ranges, affectedRange{introduced: introduced})
					open = true
				case event.Fixed != "" || event.LastAffected != "":
					if _, ok := parseNuGetVersion(event.Fixed + event.LastAffected); !ok || !open {
						return nil, false
					}
					last := &ranges[len(ranges)-1]
					last.fixed, last.lastAffected = event.Fixed, event.LastAffected
					open = false
				}
			}
		}
	}
	return ranges, len(ranges) > 0
}

func findRange(ranges []affectedRange, version nugetVersion) (affectedRange, bool) {
	for _, r := range ranges {
		if version.compare(r.introduced) < 0 {
			continue
		}
		if end, ok := parseNuGetVersion(r.fixed); ok && version.compare(end) >= 0 {
			continue
		}
		if end, ok := parseNuGetVersion(r.lastAffected); ok && version.compare(end) > 0 {
			continue
		}
		return r, true
	}
	return affectedRange{}, false
}

// fetchAdvisories returns the advisories it could get, by identifier, and an error
// when some are missing.
func fetchAdvisories(ctx context.Context, client *http.Client, baseURL string, packages []*uniquePackage) (map[string]*advisory, error) {
	ctx, cancel := context.WithTimeout(ctx, osvTimeout)
	defer cancel()

	var (
		mu         sync.Mutex
		wg         sync.WaitGroup
		advisories = map[string]*advisory{}
		requested  = map[string]bool{}
		failed     int
		firstErr   error
		slots      = make(chan struct{}, osvParallel)
	)
	for _, p := range packages {
		for _, v := range p.vulnerabilities {
			id := advisoryID(v.AdvisoryURL)
			if requested[id] {
				continue
			}
			requested[id] = true
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				a, err := fetchAdvisory(ctx, client, baseURL, id)

				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					failed++
					if firstErr == nil {
						firstErr = err
					}
					return
				}
				advisories[id] = a
			})
		}
	}
	wg.Wait()
	if failed > 0 {
		return advisories, fmt.Errorf("%d of %d advisories could not be looked up: %w", failed, len(requested), firstErr)
	}
	return advisories, nil
}

func fetchAdvisory(ctx context.Context, client *http.Client, baseURL, id string) (*advisory, error) {
	if !advisoryIDPattern.MatchString(id) {
		return nil, fmt.Errorf("%q is not a GitHub advisory", id)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+id, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", request.URL, response.Status)
	}
	var a advisory
	if err := json.NewDecoder(io.LimitReader(response.Body, osvMaxBodyBytes)).Decode(&a); err != nil {
		return nil, fmt.Errorf("%s: %w", request.URL, err)
	}
	return &a, nil
}

// advisoryID returns the last part of an advisory address, such as
// "GHSA-7jgj-8wvc-jh57".
func advisoryID(address string) string { return path.Base(address) }
