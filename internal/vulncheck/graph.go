package vulncheck

import (
	"slices"
	"strings"
)

// graph is the resolved package graph of one project for one framework.
// Nodes are "Name/Version" keys as written in project.assets.json, plus the root,
// which stands for the project itself.
type graph struct {
	root     string
	children map[string][]string
	parents  map[string][]string
	byName   map[string]string // lower-case package name -> node
	projects map[string]bool   // nodes that are project references, not packages
}

// newGraph builds the graph from the libraries of one assets target. directDeps
// are the project's direct dependencies, such as "Newtonsoft.Json >= 13.0.1";
// only these are connected to the root.
func newGraph(root string, libraries map[string]assetsLibrary, directDeps []string) *graph {
	g := &graph{
		root:     root,
		children: map[string][]string{},
		parents:  map[string][]string{},
		byName:   map[string]string{},
		projects: map[string]bool{},
	}

	// One framework resolves exactly one version per package; names are case-insensitive.
	for node, lib := range libraries {
		name, _, _ := strings.Cut(node, "/")
		g.byName[strings.ToLower(name)] = node
		g.projects[node] = lib.Type == "project"
	}

	for node, lib := range libraries {
		for depName := range lib.Dependencies {
			g.connect(node, depName)
		}
	}
	for _, dep := range directDeps {
		if fields := strings.Fields(dep); len(fields) > 0 {
			g.connect(root, fields[0])
		}
	}

	// Sorted children make the output the same on every run.
	for _, children := range g.children {
		slices.Sort(children)
	}
	return g
}

// connect adds an edge to the version of toName that was actually resolved.
// The version a library requested is ignored: it is only a minimum, and linking
// to it would point at a node that does not exist.
func (g *graph) connect(from, toName string) {
	to, ok := g.byName[strings.ToLower(toName)]
	if !ok {
		return
	}
	g.children[from] = append(g.children[from], to)
	g.parents[to] = append(g.parents[to], from)
}

// node returns the resolved node of a package name.
func (g *graph) node(name string) (string, bool) {
	node, ok := g.byName[strings.ToLower(name)]
	return node, ok
}

// topLevelDependencies returns the project's direct dependencies that bring in target.
func (g *graph) topLevelDependencies(target string) []string {
	return g.topLevelLeadingTo(g.ancestors(target))
}

// displayName returns the node as "Name/Version", or "Name (project)" for a project
// reference, whose version says nothing about what to upgrade.
func (g *graph) displayName(node string) string {
	if name, _, _ := strings.Cut(node, "/"); g.projects[node] {
		return name + " (project)"
	}
	return node
}

// rootPackages returns the packages through which target enters the solution: the
// first package on each path from the project, looking past project references,
// which cannot be upgraded. It is target itself when a project references it.
func (g *graph) rootPackages(target string) []string {
	leadsToTarget := g.ancestors(target)
	var roots []string
	seen := map[string]bool{}
	queue := []string{g.root}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for _, child := range g.children[node] {
			if !leadsToTarget[child] || seen[child] {
				continue
			}
			seen[child] = true
			if g.projects[child] {
				queue = append(queue, child)
			} else {
				roots = append(roots, child)
			}
		}
	}
	return roots
}

// pathsTo returns dependency paths from each top-level dependency down to target,
// shortest first, with at most maxPerTopLevel paths per top-level dependency
// (0 means no limit). Paths do not include the root.
func (g *graph) pathsTo(target string, maxPerTopLevel int) [][]string {
	leadsToTarget := g.ancestors(target)
	var paths [][]string
	for _, top := range g.topLevelLeadingTo(leadsToTarget) {
		paths = append(paths, g.pathsFrom(top, target, leadsToTarget, maxPerTopLevel)...)
	}
	return paths
}

func (g *graph) topLevelLeadingTo(leadsToTarget map[string]bool) []string {
	var tops []string
	for _, child := range g.children[g.root] {
		if leadsToTarget[child] {
			tops = append(tops, child)
		}
	}
	return tops
}

// ancestors returns target and every node that depends on it directly or transitively.
func (g *graph) ancestors(target string) map[string]bool {
	seen := map[string]bool{target: true}
	queue := []string{target}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for _, parent := range g.parents[node] {
			if !seen[parent] {
				seen[parent] = true
				queue = append(queue, parent)
			}
		}
	}
	return seen
}

// pathsFrom finds paths from start to target breadth-first, so shorter paths come
// first. It only follows nodes that lead to target, which keeps the search small
// even in large graphs, and it never revisits a node within one path.
//
// With a limit, each node is passed at most that many times: the shorter paths that
// passed it before already lead to enough results. Without this, the number of paths
// can grow exponentially with the depth of the graph.
func (g *graph) pathsFrom(start, target string, leadsToTarget map[string]bool, limit int) [][]string {
	var paths [][]string
	passed := map[string]int{}
	queue := [][]string{{start}}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]

		last := path[len(path)-1]
		if limit > 0 && passed[last] == limit {
			continue
		}
		passed[last]++
		if last == target {
			paths = append(paths, path)
			if limit > 0 && len(paths) == limit {
				break
			}
			continue
		}

		for _, child := range g.children[last] {
			if leadsToTarget[child] && !slices.Contains(path, child) {
				queue = append(queue, append(slices.Clone(path), child))
			}
		}
	}
	return paths
}
