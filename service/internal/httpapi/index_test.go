package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseIndexQuery(t *testing.T) {
	cases := []struct {
		url, q     string
		page, size int
		wantOK     bool
	}{
		{"/items/search", "", 1, 20, true},
		{"/items/search?q=ali&page=2&page_size=50", "ali", 2, 50, true},
		{"/items/search?page=0", "", 0, 0, false},
		{"/items/search?page_size=101", "", 0, 0, false},
		{"/items/search?page_size=abc", "", 0, 0, false},
		{"/items/search?q=bad%0Akey", "", 0, 0, false},
	}
	for _, tt := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tt.url, nil)
		q, page, size, ok := parseIndexQuery(rec, req)
		if ok != tt.wantOK || q != tt.q || page != tt.page || size != tt.size {
			t.Errorf("%s: got %q %d %d %v", tt.url, q, page, size, ok)
		}
	}
}

func TestIndexBFFAllowsOnlySearchRead(t *testing.T) {
	if !bffAllowed(http.MethodGet, "/vault/api/v1/items/search") {
		t.Fatal("search must be readable by first-party BFF")
	}
	if bffAllowed(http.MethodPost, "/vault/api/v1/index/backfill") {
		t.Fatal("BFF must not write index")
	}
	if bffAllowed(http.MethodGet, "/vault/api/v1/items/abcd") {
		t.Fatal("raw item endpoint remains forbidden")
	}
}
