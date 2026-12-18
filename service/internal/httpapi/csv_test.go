package httpapi

import "testing"

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{
		"normal":   "normal",
		"=cmd":     "'=cmd",
		"+1":       "'+1",
		"-1":       "'-1",
		"@x":       "'@x",
		"a,b":      `"a,b"`,
		`a"b`:      `"a""b"`,
		"line\nbr": "\"line\nbr\"",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q)=%q, want %q", in, got, want)
		}
	}
}
