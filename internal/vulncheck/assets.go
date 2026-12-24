package vulncheck

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// assetsFile is the part of a project's obj/project.assets.json that this tool reads.
type assetsFile struct {
	// Targets maps a framework (for example "net8.0") to its resolved libraries,
	// keyed "Name/Version". Runtime-specific targets such as "net8.0/win-x64"
	// only add runtime packages and are not used.
	Targets map[string]map[string]assetsLibrary `json:"targets"`

	// ProjectFileDependencyGroups lists the project's direct dependencies per
	// framework, for example "Newtonsoft.Json >= 13.0.1".
	ProjectFileDependencyGroups map[string][]string `json:"projectFileDependencyGroups"`

	Project struct {
		Frameworks map[string]struct {
			TargetAlias string `json:"targetAlias"`
		} `json:"frameworks"`
	} `json:"project"`
}

type assetsLibrary struct {
	Type string `json:"type"` // "package" or "project"

	// Dependencies maps a dependency name to the version range the library
	// requested, which is not necessarily the version that was resolved.
	Dependencies map[string]string `json:"dependencies"`
}

func readAssets(path string) (*assetsFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading assets file (has the project been restored?): %w", err)
	}
	var assets assetsFile
	if err := json.Unmarshal(data, &assets); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &assets, nil
}

// graph returns the resolved dependency graph of one framework, rooted at root.
func (a *assetsFile) graph(root, framework string) (*graph, error) {
	names := a.frameworkNames(framework)

	targetKey, ok := findKey(a.Targets, names...)
	if !ok {
		return nil, fmt.Errorf("framework %q not found in project.assets.json", framework)
	}

	var direct []string
	if groupKey, ok := findKey(a.ProjectFileDependencyGroups, append(names, targetKey)...); ok {
		direct = append(direct, a.ProjectFileDependencyGroups[groupKey]...)
	}
	// Older assets files keep framework-independent dependencies under "".
	direct = append(direct, a.ProjectFileDependencyGroups[""]...)

	return newGraph(root, a.Targets[targetKey], direct), nil
}

// frameworkNames returns the names a framework may have in the assets file.
// dotnet reports the alias from the project file (for example "net8.0-windows"),
// while NuGet may key it by its full name (for example "net8.0-windows7.0").
func (a *assetsFile) frameworkNames(framework string) []string {
	names := []string{framework}
	for name, fw := range a.Project.Frameworks {
		if strings.EqualFold(name, framework) || strings.EqualFold(fw.TargetAlias, framework) {
			names = append(names, name, fw.TargetAlias)
		}
	}
	return names
}

// findKey returns the first of names present in m, preferring exact matches.
func findKey[V any](m map[string]V, names ...string) (string, bool) {
	for _, name := range names {
		if _, ok := m[name]; ok && name != "" {
			return name, true
		}
	}
	for _, name := range names {
		for key := range m {
			if name != "" && strings.EqualFold(key, name) {
				return key, true
			}
		}
	}
	return "", false
}
