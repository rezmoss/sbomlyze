package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

type TreeNode struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Version     string     `json:"version"`
	Type        string     `json:"type"`
	Children    []TreeNode `json:"children,omitempty"`
	HasChildren bool       `json:"hasChildren"`
	ChildrenIDs []string   `json:"childrenIds,omitempty"`
}

type ComponentDetail struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	PURL         string            `json:"purl,omitempty"`
	Type         string            `json:"type"`
	Licenses     []string          `json:"licenses,omitempty"`
	Hashes       map[string]string `json:"hashes,omitempty"`
	Dependencies []string          `json:"dependencies,omitempty"`
	Supplier     string            `json:"supplier,omitempty"`
	RawJSON      json.RawMessage   `json:"rawJson,omitempty"`
	FileCount    int               `json:"fileCount"`
}

// maxUploadBytes caps the whole upload request body. A var so tests can lower it.
var maxUploadBytes int64 = 500 << 20

func handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "Upload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Failed to parse form: "+err.Error(), http.StatusBadRequest)
		return
	}

	file, _, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "Failed to get file: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "Failed to read file: "+err.Error(), http.StatusBadRequest)
		return
	}

	var comps []sbom.Component
	var info sbom.SBOMInfo
	var warnings []string

	if sbom.IsCycloneDX(data) {
		comps, info, err = sbom.ParseCycloneDXWithInfo(data)
	} else if sbom.IsCycloneDXXML(data) {
		comps, info, err = sbom.ParseCycloneDXXMLWithInfo(data)
	} else if sbom.IsSyft(data) {
		comps, info, err = sbom.ParseSyftWithInfo(data)
		if skipped := (*sbom.SkippedError)(nil); errors.As(err, &skipped) {
			// keep parsed comps, warn it's partial
			warnings = append(warnings, err.Error())
			err = nil
		}
	} else if sbom.IsSPDX(data) {
		comps, err = sbom.ParseSPDXFromBytes(data)
	} else {
		http.Error(w, "Unknown SBOM format", http.StatusBadRequest)
		return
	}

	if err != nil {
		http.Error(w, "Failed to parse SBOM: "+err.Error(), http.StatusBadRequest)
		return
	}

	comps = sbom.NormalizeComponents(comps)
	stats := analysis.ComputeStats(comps)
	depGraph := analysis.BuildDependencyGraph(comps)

	relationships := info.RelationshipCounts
	if relationships == nil {
		relationships = extractRelationships(data)
	}

	compIndex := buildCompIndex(comps)
	searchIndex := buildSearchIndex(comps)

	var fileIdx *FileIndex
	if sbom.IsSyft(data) {
		fileIdx = buildFileIndex(data, comps, compIndex)
	} else {
		fileIdx = buildFileIndexFromLocations(comps, compIndex)
	}

	state.mu.Lock()
	state.Components = comps
	state.Info = info
	state.Stats = stats
	state.DepGraph = depGraph
	state.Relationships = relationships
	state.RawSBOMData = data
	state.CompIndex = compIndex
	state.SearchIndex = searchIndex
	state.FileIndex = fileIdx
	state.Warnings = warnings
	state.mu.Unlock()

	resp := map[string]interface{}{
		"success":    true,
		"components": len(comps),
		"info":       info,
	}
	if fileIdx != nil {
		resp["filesCount"] = fileIdx.TotalFiles
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func handleGetTree(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	offset := parseIntParam(r, "offset", 0)
	limit := parseIntParam(r, "limit", 200)

	state.mu.RLock()
	defer state.mu.RUnlock()

	total := len(state.Components)

	if total == 0 {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"nodes": []TreeNode{},
			"total": 0,
		})
		return
	}

	const treeThreshold = 5000

	if total > treeThreshold {
		// Large dataset: return flat paginated list (no tree expansion)
		if offset > total {
			offset = total
		}
		end := offset + limit
		if end > total {
			end = total
		}

		nodes := make([]TreeNode, 0, end-offset)
		for i := offset; i < end; i++ {
			c := state.Components[i]
			nodes = append(nodes, TreeNode{
				ID:          c.ID,
				Name:        c.Name,
				Version:     c.Version,
				Type:        analysis.ExtractPURLType(c.PURL),
				HasChildren: len(state.DepGraph[c.ID]) > 0,
				ChildrenIDs: state.DepGraph[c.ID],
			})
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"nodes": nodes,
			"total": total,
		})
		return
	}

	// Small dataset: build full tree structure
	compMap := make(map[string]sbom.Component)
	for _, c := range state.Components {
		compMap[c.ID] = c
	}

	roots := analysis.FindRoots(state.DepGraph)

	if len(roots) == 0 {
		for _, c := range state.Components {
			roots = append(roots, c.ID)
		}
		sort.Strings(roots)
	}

	b := &treeBuilder{depGraph: state.DepGraph, compMap: compMap, budget: maxTreeCost, onPath: map[string]bool{}}
	var treeNodes []TreeNode
	for _, rootID := range roots {
		if comp, ok := compMap[rootID]; ok {
			treeNodes = append(treeNodes, b.node(comp, 0))
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"nodes": treeNodes,
		"total": len(treeNodes),
	})
}

// tree budget: 1 per node + child IDs
const maxTreeCost = 200_000

// pre-expanded levels below each root
const treeMaxDepth = 2

type treeBuilder struct {
	depGraph map[string][]string
	compMap  map[string]sbom.Component
	budget   int
	onPath   map[string]bool // ancestors on current path, skips cycles
}

func (b *treeBuilder) node(comp sbom.Component, depth int) TreeNode {
	deps := b.depGraph[comp.ID]
	b.budget -= 1 + len(deps)
	node := TreeNode{
		ID:          comp.ID,
		Name:        comp.Name,
		Version:     comp.Version,
		Type:        analysis.ExtractPURLType(comp.PURL),
		ChildrenIDs: deps,
		HasChildren: len(deps) > 0,
	}
	if depth >= treeMaxDepth || len(deps) == 0 {
		return node
	}
	b.onPath[comp.ID] = true
	defer delete(b.onPath, comp.ID)
	for _, childID := range deps {
		if b.budget <= 0 {
			break
		}
		if b.onPath[childID] {
			continue
		}
		if childComp, ok := b.compMap[childID]; ok {
			node.Children = append(node.Children, b.node(childComp, depth+1))
		}
	}
	return node
}

func handleGetStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	state.mu.RLock()
	defer state.mu.RUnlock()

	response := map[string]interface{}{
		"stats": state.Stats,
		"info":  state.Info,
	}

	if len(state.Relationships) > 0 {
		response["relationships"] = state.Relationships
	}
	if len(state.Warnings) > 0 {
		response["warnings"] = state.Warnings
	}

	if state.Stats.TotalComponents > 0 {
		total := float64(state.Stats.TotalComponents)
		response["coverage"] = map[string]interface{}{
			"cpe_percent":     float64(state.Stats.WithCPEs) / total * 100,
			"purl_percent":    float64(state.Stats.WithPURL) / total * 100,
			"license_percent": float64(state.Stats.TotalComponents-state.Stats.WithoutLicense) / total * 100,
			"hash_percent":    float64(state.Stats.WithHashes) / total * 100,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func handleGetComponent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/component/")
	if id == "" {
		http.Error(w, "Component ID required", http.StatusBadRequest)
		return
	}

	state.mu.RLock()
	defer state.mu.RUnlock()

	idx, ok := state.CompIndex[id]
	if !ok || idx >= len(state.Components) {
		http.Error(w, "Component not found", http.StatusNotFound)
		return
	}

	c := state.Components[idx]
	detail := ComponentDetail{
		ID:           c.ID,
		Name:         c.Name,
		Version:      c.Version,
		PURL:         c.PURL,
		Type:         analysis.ExtractPURLType(c.PURL),
		Licenses:     c.Licenses,
		Hashes:       c.Hashes,
		Dependencies: state.DepGraph[c.ID],
		Supplier:     c.Supplier,
		RawJSON:      c.RawJSON,
	}

	if state.FileIndex != nil {
		detail.FileCount = len(state.FileIndex.CompToFiles[idx])
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(detail)
}

func handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	query := strings.ToLower(r.URL.Query().Get("q"))
	if query == "" {
		http.Error(w, "Search query required", http.StatusBadRequest)
		return
	}

	state.mu.RLock()
	defer state.mu.RUnlock()

	var results []ComponentDetail

	for i, searchStr := range state.SearchIndex {
		if strings.Contains(searchStr, query) {
			c := state.Components[i]
			results = append(results, ComponentDetail{
				ID:       c.ID,
				Name:     c.Name,
				Version:  c.Version,
				PURL:     c.PURL,
				Type:     analysis.ExtractPURLType(c.PURL),
				Licenses: c.Licenses,
				Supplier: c.Supplier,
			})
		}
	}

	if results == nil {
		results = []ComponentDetail{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"results": results,
		"total":   len(results),
	})
}

func parseIntParam(r *http.Request, name string, defaultVal int) int {
	s := r.URL.Query().Get(name)
	if s == "" {
		return defaultVal
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return defaultVal
	}
	return v
}

func buildCompIndex(comps []sbom.Component) map[string]int {
	idx := make(map[string]int, len(comps))
	for i, c := range comps {
		idx[c.ID] = i
	}
	return idx
}

func buildSearchIndex(comps []sbom.Component) []string {
	index := make([]string, len(comps))
	for i, c := range comps {
		index[i] = strings.ToLower(
			c.Name + " " +
				c.Version + " " +
				c.PURL + " " +
				c.ID + " " +
				c.Supplier + " " +
				strings.Join(c.CPEs, " ") + " " +
				strings.Join(c.Licenses, " ") + " " +
				string(c.RawJSON),
		)
	}
	return index
}

func extractRelationships(data []byte) map[string]int {
	var doc struct {
		ArtifactRelationships []struct {
			Type string `json:"type"`
		} `json:"artifactRelationships"`
	}

	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}

	if len(doc.ArtifactRelationships) == 0 {
		return nil
	}

	counts := make(map[string]int)
	for _, rel := range doc.ArtifactRelationships {
		if rel.Type != "" {
			counts[rel.Type]++
		}
	}

	return counts
}
