package web

import (
	"bytes"
	"fmt"
	"strings"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/rezmoss/sbomlyze/internal/analysis"
	"github.com/rezmoss/sbomlyze/internal/sbom"
)

func webTestdataPath(name string) string {
	return filepath.Join("..", "..", "testdata", name)
}

func resetState() {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.Components = nil
	state.Info = sbom.SBOMInfo{}
	state.Stats = analysis.Stats{}
	state.DepGraph = nil
	state.Relationships = nil
	state.RawSBOMData = nil
	state.CompIndex = nil
	state.SearchIndex = nil
	state.FileIndex = nil
}

func loadTestState(comps []sbom.Component, info sbom.SBOMInfo) {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.Components = comps
	state.Info = info
	state.Stats = analysis.ComputeStats(comps)
	state.DepGraph = analysis.BuildDependencyGraph(comps)
	state.CompIndex = buildCompIndex(comps)
	state.SearchIndex = buildSearchIndex(comps)
}

func createMultipartRequest(filePath string) (*http.Request, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(data); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	req := httptest.NewRequest(http.MethodPost, "/api/upload", body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req, nil
}

func TestExtractRelationships(t *testing.T) {
	t.Run("extracts relationship counts from Syft format", func(t *testing.T) {
		data := []byte(`{
			"artifactRelationships": [
				{"type": "contains"},
				{"type": "contains"},
				{"type": "dependency-of"},
				{"type": "evident-by"}
			]
		}`)

		result := extractRelationships(data)

		if result == nil {
			t.Fatal("expected non-nil result")
		}
		if result["contains"] != 2 {
			t.Errorf("expected 2 contains, got %d", result["contains"])
		}
		if result["dependency-of"] != 1 {
			t.Errorf("expected 1 dependency-of, got %d", result["dependency-of"])
		}
		if result["evident-by"] != 1 {
			t.Errorf("expected 1 evident-by, got %d", result["evident-by"])
		}
	})

	t.Run("returns nil for non-Syft format", func(t *testing.T) {
		data := []byte(`{
			"bomFormat": "CycloneDX",
			"components": []
		}`)

		result := extractRelationships(data)

		if result != nil {
			t.Errorf("expected nil for non-Syft format, got %v", result)
		}
	})

	t.Run("returns nil for invalid JSON", func(t *testing.T) {
		data := []byte(`invalid json`)

		result := extractRelationships(data)

		if result != nil {
			t.Errorf("expected nil for invalid JSON, got %v", result)
		}
	})

	t.Run("returns nil for empty relationships", func(t *testing.T) {
		data := []byte(`{
			"artifactRelationships": []
		}`)

		result := extractRelationships(data)

		if result != nil {
			t.Errorf("expected nil for empty relationships, got %v", result)
		}
	})

	t.Run("handles missing type field", func(t *testing.T) {
		data := []byte(`{
			"artifactRelationships": [
				{"type": "contains"},
				{"other": "field"},
				{"type": ""}
			]
		}`)

		result := extractRelationships(data)

		if result == nil {
			t.Fatal("expected non-nil result")
		}
		if result["contains"] != 1 {
			t.Errorf("expected 1 contains, got %d", result["contains"])
		}
		if _, exists := result[""]; exists {
			t.Errorf("empty type should not be counted")
		}
	})
}

// --- Upload Handler Tests ---

func TestHandleUpload_CycloneDX(t *testing.T) {
	resetState()
	req, err := createMultipartRequest(webTestdataPath("cyclonedx-before.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if resp["success"] != true {
		t.Error("expected success=true")
	}
	if int(resp["components"].(float64)) != 3 {
		t.Errorf("expected 3 components, got %v", resp["components"])
	}
}

func TestHandleUpload_TooLarge(t *testing.T) {
	resetState()
	old := maxUploadBytes
	maxUploadBytes = 1024
	t.Cleanup(func() { maxUploadBytes = old })

	req, err := createMultipartRequest(webTestdataPath("syft-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestHandleUpload_Syft(t *testing.T) {
	resetState()
	req, err := createMultipartRequest(webTestdataPath("syft-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if int(resp["components"].(float64)) != 3 {
		t.Errorf("expected 3 components, got %v", resp["components"])
	}
}

func TestHandleUpload_SPDX(t *testing.T) {
	resetState()
	req, err := createMultipartRequest(webTestdataPath("spdx-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if int(resp["components"].(float64)) != 2 {
		t.Errorf("expected 2 components, got %v", resp["components"])
	}
}

func TestHandleUpload_UnknownFormat(t *testing.T) {
	resetState()
	req, err := createMultipartRequest(webTestdataPath("invalid.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rr.Code)
	}
}

func TestHandleUpload_NoFile(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/upload", nil)
	req.Header.Set("Content-Type", "multipart/form-data; boundary=---")
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rr.Code)
	}
}

// --- Tree Handler Tests ---

func TestHandleGetTree_WithData(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "a", Version: "1.0", Dependencies: []string{"b"}},
		{ID: "b", Name: "b", Version: "1.0"},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/tree", nil)
	rr := httptest.NewRecorder()
	handleGetTree(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		Nodes []TreeNode `json:"nodes"`
		Total int        `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse: %v", err)
	}
	if len(resp.Nodes) == 0 {
		t.Error("expected non-empty tree")
	}
	if resp.Total == 0 {
		t.Error("expected non-zero total")
	}
}

func TestHandleGetTree_Empty(t *testing.T) {
	resetState()
	req := httptest.NewRequest(http.MethodGet, "/api/tree", nil)
	rr := httptest.NewRecorder()
	handleGetTree(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		Nodes []TreeNode `json:"nodes"`
		Total int        `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if len(resp.Nodes) != 0 {
		t.Errorf("expected empty tree, got %d nodes", len(resp.Nodes))
	}
	if resp.Total != 0 {
		t.Errorf("expected total=0, got %d", resp.Total)
	}
}

func TestHandleGetTree_NoDeps(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "a", Version: "1.0"},
		{ID: "b", Name: "b", Version: "1.0"},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/tree", nil)
	rr := httptest.NewRecorder()
	handleGetTree(rr, req)

	var resp struct {
		Nodes []TreeNode `json:"nodes"`
		Total int        `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	// With no deps, all components become roots
	if len(resp.Nodes) != 2 {
		t.Errorf("expected 2 root nodes (no deps), got %d", len(resp.Nodes))
	}
	if resp.Total != 2 {
		t.Errorf("expected total=2, got %d", resp.Total)
	}
}

// --- Stats Handler Tests ---

func TestHandleGetStats_WithData(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "a", Version: "1.0", PURL: "pkg:npm/a@1.0"},
		{ID: "b", Name: "b", Version: "1.0"},
	}, sbom.SBOMInfo{OSName: "alpine"})

	req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	rr := httptest.NewRecorder()
	handleGetStats(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if _, ok := resp["stats"]; !ok {
		t.Error("expected 'stats' field in response")
	}
}

func TestHandleGetStats_Empty(t *testing.T) {
	resetState()
	req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	rr := httptest.NewRecorder()
	handleGetStats(rr, req)

	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	stats := resp["stats"].(map[string]interface{})
	if stats["total_components"].(float64) != 0 {
		t.Errorf("expected 0 total components, got %v", stats["total_components"])
	}
}

func TestHandleGetStats_CoveragePercentages(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "a", PURL: "pkg:npm/a@1.0"},
		{ID: "b", Name: "b"},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	rr := httptest.NewRecorder()
	handleGetStats(rr, req)

	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	coverage, ok := resp["coverage"].(map[string]interface{})
	if !ok {
		t.Fatal("expected coverage field")
	}
	purlPct := coverage["purl_percent"].(float64)
	if purlPct != 50 {
		t.Errorf("expected purl_percent=50, got %v", purlPct)
	}
}

// --- Component Handler Tests ---

func TestHandleGetComponent_Found(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "pkg:npm/test", Name: "test", Version: "1.0"},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/component/pkg:npm/test", nil)
	rr := httptest.NewRecorder()
	handleGetComponent(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
	var detail ComponentDetail
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if detail.Name != "test" {
		t.Errorf("expected name=test, got %s", detail.Name)
	}
}

func TestHandleGetComponent_NotFound(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "a"},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/component/nonexistent", nil)
	rr := httptest.NewRecorder()
	handleGetComponent(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", rr.Code)
	}
}

// --- Search Handler Tests ---

func TestHandleSearch_ByName(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "lodash", Version: "4.17.21"},
		{ID: "b", Name: "express", Version: "4.18.0"},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/search?q=lodash", nil)
	rr := httptest.NewRecorder()
	handleSearch(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rr.Code)
	}
	var resp struct {
		Results []ComponentDetail `json:"results"`
		Total   int               `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Errorf("expected 1 result, got %d", len(resp.Results))
	}
	if resp.Total != 1 {
		t.Errorf("expected total=1, got %d", resp.Total)
	}
	if len(resp.Results) > 0 && resp.Results[0].Name != "lodash" {
		t.Errorf("expected lodash, got %s", resp.Results[0].Name)
	}
}

func TestHandleSearch_ByLicense(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "mit-pkg", Licenses: []string{"MIT"}},
		{ID: "b", Name: "gpl-pkg", Licenses: []string{"GPL-3.0"}},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/search?q=mit", nil)
	rr := httptest.NewRecorder()
	handleSearch(rr, req)

	var resp struct {
		Results []ComponentDetail `json:"results"`
		Total   int               `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if len(resp.Results) != 1 {
		t.Errorf("expected 1 result for MIT search, got %d", len(resp.Results))
	}
}

func TestHandleSearch_NoResults(t *testing.T) {
	resetState()
	loadTestState([]sbom.Component{
		{ID: "a", Name: "lodash"},
	}, sbom.SBOMInfo{})

	req := httptest.NewRequest(http.MethodGet, "/api/search?q=nonexistent", nil)
	rr := httptest.NewRecorder()
	handleSearch(rr, req)

	var resp struct {
		Results []ComponentDetail `json:"results"`
		Total   int               `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if len(resp.Results) != 0 {
		t.Errorf("expected 0 results, got %d", len(resp.Results))
	}
	if resp.Total != 0 {
		t.Errorf("expected total=0, got %d", resp.Total)
	}
}


func TestTreeBuilderBoundsDenseCyclicGraph(t *testing.T) {
	// dense cyclic graph, no roots
	const n = 1000
	compMap := make(map[string]sbom.Component, n)
	ids := make([]string, n)
	for i := range n {
		ids[i] = fmt.Sprintf("c%d", i)
		compMap[ids[i]] = sbom.Component{ID: ids[i], Name: ids[i]}
	}
	graph := make(map[string][]string, n)
	for _, id := range ids {
		graph[id] = ids
	}
	b := &treeBuilder{depGraph: graph, compMap: compMap, budget: maxTreeCost, onPath: map[string]bool{}}
	count := 0
	var walk func(TreeNode)
	walk = func(node TreeNode) {
		count++
		for _, c := range node.Children {
			if c.ID == node.ID {
				t.Fatalf("node %s expanded as its own child", node.ID)
			}
			walk(c)
		}
	}
	for _, id := range ids {
		walk(b.node(compMap[id], 0))
	}
	if count > 2*n {
		t.Errorf("tree expanded to %d nodes, budget ignored", count)
	}
}

// partial Syft parse must warn the user
func TestUploadPartialSyftReportsWarning(t *testing.T) {
	doc := `{"descriptor":{"name":"syft","version":"1.0.0"},"schema":{"version":"16.0.0"},"source":{"type":"image","metadata":{}},
"artifacts":[{"id":"a","name":"good","version":"1.0","type":"npm"},{"id":"b","name":"hidden","version":"1.0","licenses":"GPL-3.0"}]}`
	path := filepath.Join(t.TempDir(), "syft.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	req, err := createMultipartRequest(path)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("upload status %d: %s", rr.Code, rr.Body.String())
	}
	var up struct {
		Components int      `json:"components"`
		Warnings   []string `json:"warnings"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &up); err != nil {
		t.Fatal(err)
	}
	if up.Components != 1 || len(up.Warnings) != 1 || !strings.Contains(up.Warnings[0], "skipped 1 malformed artifact") {
		t.Errorf("upload response = %+v", up)
	}

	rr = httptest.NewRecorder()
	handleGetStats(rr, httptest.NewRequest(http.MethodGet, "/api/stats", nil))
	if !strings.Contains(rr.Body.String(), "skipped 1 malformed artifact") {
		t.Errorf("stats must keep the warning for the UI: %s", rr.Body.String())
	}
}

func TestHandleUpload_StatsExcludeFileEntries(t *testing.T) {
	resetState()
	req, err := createMultipartRequest(webTestdataPath("real-cyclonedx-alpine.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rr.Code, rr.Body.String())
	}
	// 96 comps: 15 libs, 1 OS, 80 files
	if got := state.Stats.TotalComponents; got != 15 {
		t.Errorf("stats total = %d, want 15 packages", got)
	}
	if state.Stats.ByType["file"] != 0 || state.Stats.WithHashes != 0 {
		t.Errorf("file entries counted: by_type=%v with_hashes=%d", state.Stats.ByType, state.Stats.WithHashes)
	}
}

// SPDX upload keeps info, files, ownership
func TestHandleUpload_SPDXInfoAndFiles(t *testing.T) {
	resetState()
	req, err := createMultipartRequest(webTestdataPath("real-spdx-alpine.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rr.Code, rr.Body.String())
	}
	if state.Info.Format != "SPDX" || state.Info.SpecVersion == "" {
		t.Errorf("info = %+v, want SPDX metadata", state.Info)
	}
	var resp struct {
		Components int `json:"components"`
		FilesCount int `json:"filesCount"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Components != state.Stats.TotalComponents {
		t.Errorf("components = %d, stats = %d", resp.Components, state.Stats.TotalComponents)
	}
	if n := len(state.Info.Files); n != 80 || resp.FilesCount < n {
		t.Errorf("filesCount=%d, SPDX files=%d, want 80", resp.FilesCount, n)
	}
	owned := 0
	for _, f := range state.FileIndex.Files {
		owned += len(f.ContainedBy)
	}
	if owned == 0 {
		t.Error("no file ownership from SPDX CONTAINS relationships")
	}
}

// owned+located file counts once; layers indexed
func TestFileIndexOwnedAndLocatedFileCountsOnce(t *testing.T) {
	comps := []sbom.Component{{ID: "a", Name: "a", Locations: []string{"/usr/lib/a.so"}, OwnedFiles: []string{"/usr/lib/a.so"}}}
	inv := []sbom.FileEntry{{Path: "/usr/lib/a.so", Layer: "sha256:l1"}}
	idx := buildFileIndexFromLocations(comps, buildCompIndex(comps), inv)
	if got := len(idx.CompToFiles[0]); got != 1 {
		t.Errorf("component files = %d, want 1", got)
	}
	if len(idx.Layers) != 1 || len(idx.LayerToFiles["sha256:l1"]) != 1 {
		t.Errorf("layers = %+v, layer files = %v", idx.Layers, idx.LayerToFiles)
	}
}

// relative loc + inventory path: one file
func TestFileIndexNormalizesRelativeLocations(t *testing.T) {
	comps := []sbom.Component{{ID: "a", Name: "a", Locations: []string{"node_modules/foo/package.json"}}}
	inv := []sbom.FileEntry{{Path: "/node_modules/foo/package.json", Hashes: map[string]string{"SHA1": "aa"}}}
	idx := buildFileIndexFromLocations(comps, buildCompIndex(comps), inv)
	if idx.TotalFiles != 1 || len(idx.LocationRefs["/node_modules/foo/package.json"]) != 1 {
		t.Errorf("files = %d, refs = %v", idx.TotalFiles, idx.LocationRefs)
	}
}

// syft: relative file + loc: one file
func TestSyftFileIndexNormalizesPaths(t *testing.T) {
	data := []byte(`{"artifacts":[{"id":"p1","name":"foo","version":"1","type":"npm","locations":[{"path":"node_modules/foo/package.json"}]}],
	  "files":[{"id":"f1","location":{"path":"node_modules/foo/package.json"}}],
	  "artifactRelationships":[],"source":{"type":"directory","name":"x"},"descriptor":{"name":"syft"}}`)
	comps, _, err := sbom.ParseDataWithInfo(data)
	if err != nil {
		t.Fatal(err)
	}
	idx := buildFileIndex(data, comps, buildCompIndex(comps))
	if idx == nil || idx.TotalFiles != 1 || len(idx.LocationRefs["/node_modules/foo/package.json"]) != 1 {
		t.Fatalf("index = %+v", idx)
	}
}
