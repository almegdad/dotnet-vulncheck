package vulncheck

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const testRoot = "App.csproj"

func joinPaths(paths [][]string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, strings.Join(p, " > "))
	}
	return out
}

// diamond: A and B are direct; both need C but request older versions than the
// resolved C/1.5.0 (B with different casing); B also depends on A.
func diamondGraph() *graph {
	libraries := map[string]assetsLibrary{
		"A/1.0.0": {Type: "package", Dependencies: map[string]string{"C": "1.0.0"}},
		"B/2.0.0": {Type: "package", Dependencies: map[string]string{"c": "1.2.0", "A": "0.9.0"}},
		"C/1.5.0": {Type: "package"},
	}
	return newGraph(testRoot, libraries, []string{"A >= 1.0.0", "B >= 2.0.0"})
}

func TestGraphLinksToResolvedVersions(t *testing.T) {
	g := diamondGraph()

	got := joinPaths(g.pathsTo("C/1.5.0", 0))
	want := []string{
		"A/1.0.0 > C/1.5.0",
		"B/2.0.0 > C/1.5.0",
		"B/2.0.0 > A/1.0.0 > C/1.5.0",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("paths:\n got %q\nwant %q", got, want)
	}

	if got, want := g.topLevelDependencies("C/1.5.0"), []string{"A/1.0.0", "B/2.0.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("top-level dependencies: got %v, want %v", got, want)
	}
	if slices.Contains(g.children[testRoot], "C/1.5.0") {
		t.Error("transitive package C must not be connected to the root")
	}
}

func TestGraphMaxPathsIsPerTopLevelDependencyAndShortestFirst(t *testing.T) {
	g := diamondGraph()

	got := joinPaths(g.pathsTo("C/1.5.0", 1))
	want := []string{"A/1.0.0 > C/1.5.0", "B/2.0.0 > C/1.5.0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("paths:\n got %q\nwant %q", got, want)
	}
}

func TestGraphNodeLookupIsCaseInsensitive(t *testing.T) {
	g := diamondGraph()
	if node, ok := g.node("c"); !ok || node != "C/1.5.0" {
		t.Errorf("node(c) = %q, %v; want C/1.5.0, true", node, ok)
	}
	if _, ok := g.node("missing"); ok {
		t.Error("node(missing) should not be found")
	}
}

func TestGraphIgnoresUnrelatedBranchesAndSurvivesCycles(t *testing.T) {
	libraries := map[string]assetsLibrary{
		"A/1.0.0": {Dependencies: map[string]string{"B": "1.0.0"}},
		"B/1.0.0": {Dependencies: map[string]string{"A": "1.0.0", "V": "1.0.0"}}, // cycle A <-> B
		"X/1.0.0": {Dependencies: map[string]string{"Y": "1.0.0"}},
		"Y/1.0.0": {},
		"V/1.0.0": {},
	}
	g := newGraph(testRoot, libraries, []string{"A >= 1.0.0", "X >= 1.0.0"})

	if got, want := joinPaths(g.pathsTo("V/1.0.0", 0)), []string{"A/1.0.0 > B/1.0.0 > V/1.0.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("paths: got %q, want %q", got, want)
	}
	if got, want := g.topLevelDependencies("V/1.0.0"), []string{"A/1.0.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("top-level dependencies: got %v, want %v", got, want)
	}
}

func TestGraphPathsThroughProjectReference(t *testing.T) {
	libraries := map[string]assetsLibrary{
		"Lib/1.0.0":     {Type: "project", Dependencies: map[string]string{"Old.Pkg": "1.0.0"}},
		"Old.Pkg/1.0.0": {Type: "package"},
	}
	g := newGraph(testRoot, libraries, []string{"Lib >= 1.0.0"})

	if got, want := joinPaths(g.pathsTo("Old.Pkg/1.0.0", 0)), []string{"Lib/1.0.0 > Old.Pkg/1.0.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("paths: got %q, want %q", got, want)
	}
}

func TestGraphRootPackagesLookPastProjects(t *testing.T) {
	// App -> Lib (project) -> Core (project) -> Mail -> Mime; App -> Web -> Mime.
	libraries := map[string]assetsLibrary{
		"Lib/1.0.0":   {Type: "project", Dependencies: map[string]string{"Core": "1.0.0"}},
		"Core/1.0.0":  {Type: "project", Dependencies: map[string]string{"Mail": "1.0.0"}},
		"Mail/1.0.0":  {Type: "package", Dependencies: map[string]string{"Mime": "1.0.0"}},
		"Web/1.0.0":   {Type: "package", Dependencies: map[string]string{"Mime": "1.0.0"}},
		"Mime/1.0.0":  {Type: "package"},
		"Other/1.0.0": {Type: "package"},
	}
	g := newGraph(testRoot, libraries, []string{"Lib >= 1.0.0", "Web >= 1.0.0", "Other >= 1.0.0"})

	got := g.rootPackages("Mime/1.0.0")
	slices.Sort(got)
	if want := []string{"Mail/1.0.0", "Web/1.0.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("rootPackages(Mime) = %v, want %v", got, want)
	}
	if got, want := g.rootPackages("Mail/1.0.0"), []string{"Mail/1.0.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("rootPackages(Mail) = %v, want %v", got, want)
	}
}

func TestGraphDisplayNameHidesProjectVersions(t *testing.T) {
	g := newGraph("root", map[string]assetsLibrary{
		"Lib/0.0.1-20260101-0630": {Type: "project"},
		"Mail/1.0.0-beta1":        {Type: "package"},
	}, nil)
	for node, want := range map[string]string{"Lib/0.0.1-20260101-0630": "Lib (project)", "Mail/1.0.0-beta1": "Mail/1.0.0-beta1"} {
		if got := g.displayName(node); got != want {
			t.Errorf("displayName(%s) = %q, want %q", node, got, want)
		}
	}
}

// In this graph the number of paths doubles on every level.
func TestGraphPathsStayFastInDeepGraphs(t *testing.T) {
	const levels = 60
	libraries := map[string]assetsLibrary{"Target/1": {}}
	for i := range levels {
		next := map[string]string{"Target": "1"}
		if i < levels-1 {
			next = map[string]string{fmt.Sprintf("A%d", i+1): "1", fmt.Sprintf("B%d", i+1): "1"}
		}
		libraries[fmt.Sprintf("A%d/1", i)] = assetsLibrary{Dependencies: next}
		libraries[fmt.Sprintf("B%d/1", i)] = assetsLibrary{Dependencies: next}
	}
	g := newGraph(testRoot, libraries, []string{"A0 >= 1"})

	paths := g.pathsTo("Target/1", 5)
	if len(paths) != 5 {
		t.Fatalf("got %d paths, want 5", len(paths))
	}
	seen := map[string]bool{}
	for _, path := range joinPaths(paths) {
		seen[path] = true
	}
	if len(seen) != 5 {
		t.Errorf("the paths are not all different: %q", joinPaths(paths))
	}
}
