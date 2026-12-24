package vulncheck

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAssetsGraphFindsFrameworkByAliasOrFullName(t *testing.T) {
	_, assets := loadFixtures(t)

	for _, framework := range []string{"net8.0-windows", "net8.0-windows7.0", "NET8.0-Windows"} {
		g, err := assets.graph("App", framework)
		if err != nil {
			t.Fatalf("graph(%q): %v", framework, err)
		}
		if want := []string{"Direct.Vuln/1.0.0", "Wrapper/3.0.0"}; !reflect.DeepEqual(g.children["App"], want) {
			t.Errorf("graph(%q): direct dependencies = %v, want %v", framework, g.children["App"], want)
		}
		// The runtime-specific target has Wrapper without dependencies; it must not be used.
		if want := []string{"Deep.Vuln/2.1.0"}; !reflect.DeepEqual(g.children["Wrapper/3.0.0"], want) {
			t.Errorf("graph(%q): Wrapper children = %v, want %v", framework, g.children["Wrapper/3.0.0"], want)
		}
	}
}

func TestAssetsGraphUnknownFramework(t *testing.T) {
	_, assets := loadFixtures(t)
	if _, err := assets.graph("App", "net6.0"); err == nil {
		t.Error("expected an error for a framework missing from the assets file")
	}
}

func TestAssetsGraphIncludesFrameworkIndependentDependencies(t *testing.T) {
	assets := &assetsFile{
		Targets: map[string]map[string]assetsLibrary{
			"net8.0": {"A/1.0.0": {Type: "package"}, "B/1.0.0": {Type: "package"}},
		},
		ProjectFileDependencyGroups: map[string][]string{
			"net8.0": {"A >= 1.0.0"},
			"":       {"B >= 1.0.0"},
		},
	}
	g, err := assets.graph("App", "net8.0")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"A/1.0.0", "B/1.0.0"}; !reflect.DeepEqual(g.children["App"], want) {
		t.Errorf("direct dependencies = %v, want %v", g.children["App"], want)
	}
}

func TestReadAssetsErrors(t *testing.T) {
	dir := t.TempDir()

	if _, err := readAssets(filepath.Join(dir, "missing.json")); err == nil || !strings.Contains(err.Error(), "restored") {
		t.Errorf("missing file: err = %v, want a hint about restore", err)
	}

	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readAssets(invalid); err == nil {
		t.Error("invalid JSON: expected an error")
	}
}

// NuGet writes a source twice when NuGet.config lists it under two names. Strict
// JSON parsers, such as encoding/json/v2, reject that.
func TestReadAssetsAcceptsDuplicateSources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "project.assets.json")
	const source = `"https://api.nuget.org/v3/index.json": {}`
	data := `{"targets": {"net8.0": {}}, "project": {"restore": {"sources": {` + source + "," + source + `}}}}`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readAssets(path); err != nil {
		t.Errorf("readAssets: %v", err)
	}
}
