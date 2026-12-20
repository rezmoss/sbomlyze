package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebWorkflow_UploadThenQuery(t *testing.T) {
	resetState()

	// Step 1: Upload a CycloneDX SBOM
	req, err := createMultipartRequest(webTestdataPath("cyclonedx-before.json"))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handleUpload(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("upload failed: %d %s", rr.Code, rr.Body.String())
	}

	var uploadResp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &uploadResp); err != nil {
		t.Fatalf("failed to parse upload response: %v", err)
	}
	componentCount := int(uploadResp["components"].(float64))
	if componentCount == 0 {
		t.Fatal("expected >0 components after upload")
	}

	// Step 2: Query the tree
	req = httptest.NewRequest(http.MethodGet, "/api/tree", nil)
	rr = httptest.NewRecorder()
	handleGetTree(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("tree request failed: %d", rr.Code)
	}
	var treeResp struct {
		Nodes []TreeNode `json:"nodes"`
		Total int        `json:"total"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &treeResp); err != nil {
		t.Fatalf("failed to parse tree response: %v", err)
	}
	treeNodes := treeResp.Nodes
	if len(treeNodes) == 0 {
		t.Error("expected non-empty tree after upload")
	}

	// Step 3: Query stats
	req = httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	rr = httptest.NewRecorder()
	handleGetStats(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("stats request failed: %d", rr.Code)
	}
	var statsResp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &statsResp); err != nil {
		t.Fatalf("failed to parse stats response: %v", err)
	}
	stats := statsResp["stats"].(map[string]interface{})
	if int(stats["total_components"].(float64)) != componentCount {
		t.Errorf("stats total_components=%v doesn't match upload count=%d",
			stats["total_components"], componentCount)
	}

	// Step 4: Search for a component
	req = httptest.NewRequest(http.MethodGet, "/api/search?q=lodash", nil)
	rr = httptest.NewRecorder()
	handleSearch(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("search request failed: %d", rr.Code)
	}

	// Step 5: Get a component by ID (use first tree node's ID)
	if len(treeNodes) > 0 {
		compID := treeNodes[0].ID
		req = httptest.NewRequest(http.MethodGet, "/api/component/"+compID, nil)
		rr = httptest.NewRecorder()
		handleGetComponent(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("get component failed: %d", rr.Code)
		}
		var detail ComponentDetail
		if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
			t.Fatalf("failed to parse component response: %v", err)
		}
		if detail.ID != compID {
			t.Errorf("expected component ID=%s, got %s", compID, detail.ID)
		}
	}
}

func TestLoopbackHostOnly(t *testing.T) {
	h := loopbackHostOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for host, want := range map[string]int{
		"localhost:8080":  http.StatusOK,
		"127.0.0.1:8080":  http.StatusOK,
		"[::1]:8080":      http.StatusOK,
		"localhost":       http.StatusOK,
		"evil.example":    http.StatusForbidden,
		"evil.example:80": http.StatusForbidden,
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
		req.Host = host
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Errorf("host %q: got %d, want %d", host, rr.Code, want)
		}
	}
}

func TestSecureHandlerBlocksCrossOriginUpload(t *testing.T) {
	h := secureHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	cases := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"cross-site fetch", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, http.StatusForbidden},
		{"legacy browser cross origin", map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
		{"same-origin page", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost:8080"}, http.StatusOK},
		{"non-browser client", nil, http.StatusOK},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/upload", nil)
		req.Host = "localhost:8080"
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, rr.Code, tc.want)
		}
	}
}
