package analysis

import (
	"fmt"
	"slices"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func TestBuildDependencyGraph(t *testing.T) {
	t.Run("builds graph from dependencies", func(t *testing.T) {
		comps := []sbom.Component{
			{ID: "pkg:npm/app", Name: "app", Version: "1.0.0", Dependencies: []string{"pkg:npm/lodash", "pkg:npm/express"}},
			{ID: "pkg:npm/lodash", Name: "lodash", Version: "4.17.21"},
			{ID: "pkg:npm/express", Name: "express", Version: "4.18.0", Dependencies: []string{"pkg:npm/lodash"}},
		}

		graph := BuildDependencyGraph(comps)

		if len(graph["pkg:npm/app"]) != 2 {
			t.Errorf("expected app to have 2 dependencies, got %d", len(graph["pkg:npm/app"]))
		}
		if len(graph["pkg:npm/express"]) != 1 {
			t.Errorf("expected express to have 1 dependency, got %d", len(graph["pkg:npm/express"]))
		}
		if len(graph["pkg:npm/lodash"]) != 0 {
			t.Errorf("expected lodash to have 0 dependencies, got %d", len(graph["pkg:npm/lodash"]))
		}
	})

	t.Run("handles empty dependencies", func(t *testing.T) {
		comps := []sbom.Component{
			{ID: "pkg:npm/lodash", Name: "lodash", Version: "4.17.21"},
		}

		graph := BuildDependencyGraph(comps)

		if len(graph) != 1 {
			t.Errorf("expected 1 entry, got %d", len(graph))
		}
	})

	t.Run("handles empty input", func(t *testing.T) {
		graph := BuildDependencyGraph([]sbom.Component{})

		if len(graph) != 0 {
			t.Errorf("expected empty graph, got %d entries", len(graph))
		}
	})
}

func TestDiffDependencyGraphs(t *testing.T) {
	t.Run("detects added dependencies", func(t *testing.T) {
		before := map[string][]string{
			"pkg:npm/app": {"pkg:npm/lodash"},
		}
		after := map[string][]string{
			"pkg:npm/app": {"pkg:npm/lodash", "pkg:npm/express"},
		}

		diff := DiffDependencyGraphs(before, after)

		if len(diff.AddedDeps) != 1 {
			t.Errorf("expected 1 added dep, got %d", len(diff.AddedDeps))
		}
		if diff.AddedDeps["pkg:npm/app"][0] != "pkg:npm/express" {
			t.Errorf("expected pkg:npm/express to be added")
		}
	})

	t.Run("detects removed dependencies", func(t *testing.T) {
		before := map[string][]string{
			"pkg:npm/app": {"pkg:npm/lodash", "pkg:npm/express"},
		}
		after := map[string][]string{
			"pkg:npm/app": {"pkg:npm/lodash"},
		}

		diff := DiffDependencyGraphs(before, after)

		if len(diff.RemovedDeps) != 1 {
			t.Errorf("expected 1 removed dep, got %d", len(diff.RemovedDeps))
		}
	})

	t.Run("no changes for identical graphs", func(t *testing.T) {
		graph := map[string][]string{
			"pkg:npm/app": {"pkg:npm/lodash"},
		}

		diff := DiffDependencyGraphs(graph, graph)

		if len(diff.AddedDeps) != 0 || len(diff.RemovedDeps) != 0 {
			t.Errorf("expected no changes")
		}
	})

	t.Run("handles new component with deps", func(t *testing.T) {
		before := map[string][]string{}
		after := map[string][]string{
			"pkg:npm/app": {"pkg:npm/lodash"},
		}

		diff := DiffDependencyGraphs(before, after)

		if len(diff.AddedDeps) != 1 {
			t.Errorf("expected 1 added dep entry, got %d", len(diff.AddedDeps))
		}
	})

	t.Run("handles removed component with deps", func(t *testing.T) {
		before := map[string][]string{
			"pkg:npm/app": {"pkg:npm/lodash"},
		}
		after := map[string][]string{}

		diff := DiffDependencyGraphs(before, after)

		if len(diff.RemovedDeps) != 1 {
			t.Errorf("expected 1 removed dep entry, got %d", len(diff.RemovedDeps))
		}
	})
}

func TestTransitiveReachability(t *testing.T) {
	t.Run("detects new transitive dependency", func(t *testing.T) {
		before := map[string][]string{
			"app":     {"express"},
			"express": {},
		}
		after := map[string][]string{
			"app":        {"express"},
			"express":    {"lodash"},
			"lodash":     {"underscore"},
			"underscore": {},
		}

		diff := DiffDependencyGraphs(before, after)

		if len(diff.TransitiveNew) == 0 {
			t.Fatal("expected new transitive dependencies")
		}

		found := make(map[string]bool)
		for _, td := range diff.TransitiveNew {
			found[td.Target] = true
		}
		if !found["underscore"] {
			t.Error("expected underscore to be detected as new transitive dep")
		}
	})

	t.Run("detects lost transitive dependency", func(t *testing.T) {
		before := map[string][]string{
			"app":     {"express"},
			"express": {"lodash"},
			"lodash":  {},
		}
		after := map[string][]string{
			"app":     {"express"},
			"express": {},
		}

		diff := DiffDependencyGraphs(before, after)

		if len(diff.TransitiveLost) == 0 {
			t.Fatal("expected lost transitive dependencies")
		}

		found := false
		for _, td := range diff.TransitiveLost {
			if td.Target == "lodash" {
				found = true
				break
			}
		}
		if !found {
			t.Error("expected lodash to be detected as lost transitive dep")
		}
	})

	t.Run("reports correct depth", func(t *testing.T) {
		before := map[string][]string{
			"app": {},
		}
		after := map[string][]string{
			"app": {"a"},
			"a":   {"b"},
			"b":   {"c"},
			"c":   {},
		}

		diff := DiffDependencyGraphs(before, after)

		var maxDepth int
		for _, td := range diff.TransitiveNew {
			if td.Depth > maxDepth {
				maxDepth = td.Depth
			}
		}
		if maxDepth < 3 {
			t.Errorf("expected depth >= 3, got %d", maxDepth)
		}
	})
}

func TestDepthSummary(t *testing.T) {
	t.Run("summarizes deps by depth", func(t *testing.T) {
		deps := []TransitiveDep{
			{Target: "a", Depth: 1},
			{Target: "b", Depth: 2},
			{Target: "c", Depth: 2},
			{Target: "d", Depth: 3},
			{Target: "e", Depth: 4},
			{Target: "f", Depth: 5},
		}

		summary := computeDepthSummary(deps)

		if summary.Depth1 != 1 {
			t.Errorf("expected 1 depth-1 dep, got %d", summary.Depth1)
		}
		if summary.Depth2 != 2 {
			t.Errorf("expected 2 depth-2 deps, got %d", summary.Depth2)
		}
		if summary.Depth3Plus != 3 {
			t.Errorf("expected 3 depth-3+ deps, got %d", summary.Depth3Plus)
		}
	})
}

func TestBFS(t *testing.T) {
	t.Run("finds shortest distances and path", func(t *testing.T) {
		graph := map[string][]string{
			"a": {"b", "c"},
			"b": {"d"},
			"c": {"d"},
			"d": {"e"},
			"e": {},
		}
		budget := 100
		r, ok := bfs(graph, "a", &budget)
		if !ok {
			t.Fatal("unexpected budget exhaustion")
		}
		for node, want := range map[string]int{"a": 0, "b": 1, "c": 1, "d": 2, "e": 3} {
			if r.dist[node] != want {
				t.Errorf("dist[%s] = %d, want %d", node, r.dist[node], want)
			}
		}
		if got := r.path("e"); !slices.Equal(got, []string{"a", "b", "d", "e"}) {
			t.Errorf("path(e) = %v", got)
		}
	})

	t.Run("handles cycles", func(t *testing.T) {
		graph := map[string][]string{"a": {"b"}, "b": {"c"}, "c": {"a"}}
		budget := 100
		r, _ := bfs(graph, "a", &budget)
		if r.dist["b"] != 1 || r.dist["c"] != 2 || r.dist["a"] != 0 {
			t.Errorf("unexpected dist %v", r.dist)
		}
	})

	t.Run("stops when budget runs out", func(t *testing.T) {
		graph := chainGraph(100)
		budget := 10
		if _, ok := bfs(graph, "n0", &budget); ok {
			t.Error("expected budget exhaustion")
		}
	})
}

func chainGraph(n int) map[string][]string {
	g := make(map[string][]string, n)
	for i := range n {
		if i+1 < n {
			g[fmt.Sprintf("n%d", i)] = []string{fmt.Sprintf("n%d", i+1)}
		} else {
			g[fmt.Sprintf("n%d", i)] = nil
		}
	}
	return g
}

// must report deepest depth across roots
func TestTransitiveNewKeepsDeepestRoot(t *testing.T) {
	before := map[string][]string{"a-root": {}, "z-root": {}}
	after := map[string][]string{
		"a-root": {"m"},
		"m":      {"evil"},
		"z-root": {"x"},
		"x":      {"y"},
		"y":      {"evil"},
		"evil":   {},
	}
	diff := DiffDependencyGraphs(before, after)
	for _, td := range diff.TransitiveNew {
		if td.Target == "evil" {
			if td.Depth != 3 {
				t.Errorf("evil depth = %d, want 3 (via %v)", td.Depth, td.Via)
			}
			if !slices.Equal(td.Via, []string{"z-root", "x", "y", "evil"}) {
				t.Errorf("evil via = %v", td.Via)
			}
			return
		}
	}
	t.Fatal("evil not reported as new transitive dep")
}

func TestTransitiveLongChainIsBounded(t *testing.T) {
	const n = 20000
	after := chainGraph(n)
	before := map[string][]string{"n0": nil}
	diff := DiffDependencyGraphs(before, after)
	if diff.Truncated {
		t.Fatal("single chain should fit the budget")
	}
	if len(diff.TransitiveNew) != n-2 {
		t.Fatalf("got %d new deps, want %d", len(diff.TransitiveNew), n-2)
	}
	for _, td := range diff.TransitiveNew {
		if len(td.Via) > maxViaNodes {
			t.Fatalf("via for %s has %d nodes, cap is %d", td.Target, len(td.Via), maxViaNodes)
		}
		if td.Target == fmt.Sprintf("n%d", n-1) {
			if td.Depth != n-1 || td.Via[0] != "n0" || td.Via[len(td.Via)-1] != td.Target || td.Via[viaHead] != viaElided {
				t.Errorf("unexpected compacted via %v depth %d", td.Via, td.Depth)
			}
			if td.Via[viaHead-1] != fmt.Sprintf("n%d", viaHead-1) || td.Via[viaHead+1] != fmt.Sprintf("n%d", n-viaTail) {
				t.Errorf("compaction boundary wrong: %v", td.Via)
			}
		}
	}
}

func TestTransitiveCyclicGraphMarksTruncated(t *testing.T) {
	// dense cycle, no roots
	const n = 3000
	after := make(map[string][]string, n)
	for i := range n {
		after[fmt.Sprintf("c%d", i)] = []string{fmt.Sprintf("c%d", (i+1)%n), fmt.Sprintf("c%d", (i+7)%n), fmt.Sprintf("c%d", (i+31)%n)}
	}
	diff := DiffDependencyGraphs(map[string][]string{}, after)
	if !diff.Truncated {
		t.Error("expected Truncated over budget")
	}
	if diff.IsEmpty() {
		t.Error("truncated diff must not report empty")
	}
}
