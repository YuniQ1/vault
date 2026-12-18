package migrate

import (
	"os"
	"strings"
	"testing"
)

func TestEmbeddedMigrationsPresent(t *testing.T) {
	entries, err := files.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 2 {
		t.Fatalf("expected up/down migrations, got %d", len(entries))
	}
	data, err := os.ReadFile("migrations/0001_init.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "account_keys") {
		t.Fatal("0001 missing account_keys")
	}
}
