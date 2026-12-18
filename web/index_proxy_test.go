package main

import "testing"

func TestBFFIndexSearchIsReadOnly(t *testing.T) {
	if !bffProxyAllowed("GET", "/v1/items/search") {
		t.Fatal("index search must be allowed")
	}
	if bffProxyAllowed("POST", "/v1/index/backfill") {
		t.Fatal("index backfill must not be proxied by web BFF")
	}
}
