package analysis

import (
	"cmp"
	"maps"
	"slices"
	"sort"

	"github.com/rezmoss/sbomlyze/internal/sbom"
)

// DependencyDiff holds dependency graph changes between two SBOMs.
type DependencyDiff struct {
	AddedDeps      map[string][]string `json:"added_deps,omitempty"`
	RemovedDeps    map[string][]string `json:"removed_deps,omitempty"`
	TransitiveNew  []TransitiveDep     `json:"transitive_new,omitempty"`
	TransitiveLost []TransitiveDep     `json:"transitive_lost,omitempty"`
	DepthSummary   *DepthSummary       `json:"depth_summary,omitempty"`
	// graph too big; transitive lists may be partial
	Truncated bool `json:"transitive_truncated,omitempty"`
}

// TransitiveDep represents a transitive dependency change.
type TransitiveDep struct {
	Target string   `json:"target"`
	Via    []string `json:"via"`
	Depth  int      `json:"depth"`
}

// DepthSummary groups new deps by hop distance.
type DepthSummary struct {
	Depth1     int `json:"depth_1"`
	Depth2     int `json:"depth_2"`
	Depth3Plus int `json:"depth_3_plus"`
}

func (d *DependencyDiff) IsEmpty() bool {
	return len(d.AddedDeps) == 0 && len(d.RemovedDeps) == 0 &&
		len(d.TransitiveNew) == 0 && len(d.TransitiveLost) == 0 && !d.Truncated
}

// BuildDependencyGraph: ID -> deps; same-ID deps unioned, sorted
func BuildDependencyGraph(comps []sbom.Component) map[string][]string {
	sets := make(map[string]map[string]bool)
	for _, c := range comps {
		set := sets[c.ID]
		if set == nil {
			set = make(map[string]bool)
			sets[c.ID] = set
		}
		for _, d := range c.Dependencies {
			set[d] = true
		}
	}
	graph := make(map[string][]string, len(sets))
	for id, set := range sets {
		if len(set) == 0 {
			graph[id] = nil
			continue
		}
		graph[id] = slices.Sorted(maps.Keys(set))
	}
	return graph
}

// DiffDependencyGraphs compares two dependency graphs.
func DiffDependencyGraphs(before, after map[string][]string) DependencyDiff {
	return DiffDependencyGraphsFrom(before, after, nil)
}

// DiffDependencyGraphsFrom: reachability only from starts, when given
func DiffDependencyGraphsFrom(before, after map[string][]string, starts []string) DependencyDiff {
	diff := DependencyDiff{
		AddedDeps:   make(map[string][]string),
		RemovedDeps: make(map[string][]string),
	}

	for id, afterDeps := range after {
		beforeDeps := before[id]
		beforeSet := ToSet(beforeDeps)

		var added []string
		for _, dep := range afterDeps {
			if !beforeSet[dep] {
				added = append(added, dep)
			}
		}
		if len(added) > 0 {
			sort.Strings(added)
			diff.AddedDeps[id] = added
		}
	}

	for id, beforeDeps := range before {
		afterDeps := after[id]
		afterSet := ToSet(afterDeps)

		var removed []string
		for _, dep := range beforeDeps {
			if !afterSet[dep] {
				removed = append(removed, dep)
			}
		}
		if len(removed) > 0 {
			sort.Strings(removed)
			diff.RemovedDeps[id] = removed
		}
	}

	// Transitive reachability changes
	diff.TransitiveNew, diff.TransitiveLost, diff.Truncated = diffReachability(before, after, starts)

	// Depth summary
	if len(diff.TransitiveNew) > 0 {
		diff.DepthSummary = computeDepthSummary(diff.TransitiveNew)
	}

	return diff
}

// caps total BFS edge walks; avoids quadratic blowup
const maxReachabilityWork = 20_000_000

// max Via len; longer paths keep head+tail
const maxViaNodes = 32

const viaElided = "…"

// BFS dists + parents from one start
type bfsResult struct {
	start  string
	dist   map[string]int
	parent map[string]string
	// ancestor at depth viaHead-1, for path compaction
	anchor map[string]string
}

const (
	viaTail = maxViaNodes / 2
	viaHead = maxViaNodes - viaTail - 1
)

// BFS charging edges to budget; false if exhausted
func bfs(graph map[string][]string, start string, budget *int) (bfsResult, bool) {
	result := bfsResult{start: start, dist: map[string]int{start: 0}, parent: map[string]string{}, anchor: map[string]string{}}
	queue := []string{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, dep := range graph[cur] {
			if *budget <= 0 {
				return result, false
			}
			*budget--
			if _, ok := result.dist[dep]; ok {
				continue
			}
			depth := result.dist[cur] + 1
			result.dist[dep] = depth
			result.parent[dep] = cur
			switch {
			case depth == viaHead-1:
				result.anchor[dep] = dep
			case depth > viaHead-1:
				result.anchor[dep] = result.anchor[cur]
			}
			queue = append(queue, dep)
		}
	}
	return result, true
}

// start..target path, compacted to maxViaNodes
func (r bfsResult) path(target string) []string {
	n := r.dist[target] + 1
	if n <= maxViaNodes {
		return r.walk(target, n)
	}
	head := r.walk(r.anchor[target], viaHead)
	head = append(head, viaElided)
	return append(head, r.walk(target, viaTail)...)
}

// last n tree-path nodes ending at node
func (r bfsResult) walk(node string, n int) []string {
	out := make([]string, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = node
		node = r.parent[node]
	}
	return out
}

// roots, or all nodes if none (cycles)
func rootsOf(graph map[string][]string) []string {
	roots := FindRoots(graph)
	if len(roots) == 0 {
		roots = slices.Sorted(maps.Keys(graph))
	}
	return roots
}

// depth>1 deps missing in other; keeps deepest path
func reachDelta(from, other map[string][]string, budget *int, starts []string) ([]TransitiveDep, bool) {
	best := make(map[string]TransitiveDep)
	complete := true
	roots := starts
	if len(roots) == 0 {
		roots = rootsOf(from)
	}
	for _, root := range roots {
		fromBFS, ok := bfs(from, root, budget)
		complete = complete && ok
		var otherBFS bfsResult
		if _, inOther := other[root]; inOther {
			otherBFS, ok = bfs(other, root, budget)
			complete = complete && ok
		}
		for dep, depth := range fromBFS.dist {
			if depth <= 1 {
				continue
			}
			if _, reached := otherBFS.dist[dep]; reached {
				continue
			}
			if prev, seen := best[dep]; seen && prev.Depth >= depth {
				continue
			}
			best[dep] = TransitiveDep{Target: dep, Via: fromBFS.path(dep), Depth: depth}
		}
		if !complete {
			break
		}
	}
	out := slices.Collect(maps.Values(best))
	slices.SortFunc(out, func(a, b TransitiveDep) int { return cmp.Compare(a.Target, b.Target) })
	return out, complete
}

func diffReachability(before, after map[string][]string, starts []string) (newDeps, lostDeps []TransitiveDep, truncated bool) {
	budget := maxReachabilityWork
	newDeps, okNew := reachDelta(after, before, &budget, starts)
	lostDeps, okLost := reachDelta(before, after, &budget, starts)
	return newDeps, lostDeps, !okNew || !okLost
}

// FindRoots returns nodes that no other node depends on.
func FindRoots(graph map[string][]string) []string {
	isDep := make(map[string]bool)
	for _, deps := range graph {
		for _, dep := range deps {
			isDep[dep] = true
		}
	}

	var roots []string
	for node := range graph {
		if !isDep[node] {
			roots = append(roots, node)
		}
	}
	sort.Strings(roots)
	return roots
}

func computeDepthSummary(deps []TransitiveDep) *DepthSummary {
	summary := &DepthSummary{}

	for _, dep := range deps {
		switch dep.Depth {
		case 1:
			summary.Depth1++
		case 2:
			summary.Depth2++
		default:
			summary.Depth3Plus++
		}
	}

	return summary
}
