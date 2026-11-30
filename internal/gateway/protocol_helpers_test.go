package gateway

import (
	"strings"
	"testing"
)

// TestSessionKeyAndTaskParamHelpers pins the small protocol helpers the session and task checks rely on.
func TestSessionKeyAndTaskParamHelpers(t *testing.T) {
	if got := streamKey(Inbound{SessionID: "abc"}); got != "http:abc" {
		t.Fatalf("http session key %q", got)
	}
	if got := streamKey(Inbound{Stream: "stdio-1"}); got != "stdio:stdio-1" {
		t.Fatalf("stdio session key %q", got)
	}
	if got := streamKey(Inbound{}); got != "" {
		t.Fatalf("empty session key %q", got)
	}

	// Session IDs: visible ASCII only, at most 256 bytes.
	ok := []string{"", "abc", "A-1_2.3", strings.Repeat("a", 256)}
	for _, id := range ok {
		if err := checkSessionID(id); err != nil {
			t.Errorf("checkSessionID(%q) = %v, want nil", id, err)
		}
	}
	bad := []string{"with space", "tab\there", "nl\n", strings.Repeat("a", 257), "café", "null\x00"}
	for _, id := range bad {
		if err := checkSessionID(id); err == nil {
			t.Errorf("checkSessionID(%q) accepted", id)
		}
	}

	// params.task is only the top-level `task` member, never _meta or another key.
	cases := map[string]bool{
		`{"task":{}}`:               true,
		`{"task":"t-1"}`:            true,
		`{"task":0}`:                true,
		`{"task":null}`:             false,
		`{"name":"x"}`:              false,
		`{"_meta":{"task":{}}}`:     false,
		`{"tasks":{}}`:              false,
		`[{"task":{}}]`:             false,
		`null`:                      false,
		``:                          false,
		`{"task":{"id":"t"},"x":1}`: true,
	}
	for params, want := range cases {
		if got := hasTaskParam(marshalJSONRaw(params)); got != want {
			t.Errorf("hasTaskParam(%s) = %v, want %v", params, got, want)
		}
	}
}
