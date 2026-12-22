//go:build !ios_extension && !sidecar_http

// The template's profile in the nextest settings a repository already has.
package sidecar

import "testing"

// Every line of the repository's stays, a table or a key it lacks is added
// once, and what it decided otherwise is a proposal beside its file.
func TestProgramTemplateTomlMerge(t *testing.T) {
	release := "[profile.ci]\nflaky-result = \"fail\"\n[profile.ci.junit]\npath = \"junit.xml\"\n"
	for _, row := range []struct {
		before string
		after  string
	}{
		{before: "# the engine's\n[profile.default]\nretries = 2 # the timer\n", after: "# the engine's\n[profile.default]\nretries = 2 # the timer\n\n" + release},
		{before: "[profile.ci]\nretries = { backoff = \"fixed\", count = 2 }\n", after: "[profile.ci]\nflaky-result = \"fail\"\nretries = { backoff = \"fixed\", count = 2 }\n\n[profile.ci.junit]\npath = \"junit.xml\"\n"},
		{before: release, after: release},
		{before: "[[profile.default.overrides]]\nfilter = 'test(timer)'\nretries = 3\n", after: "[[profile.default.overrides]]\nfilter = 'test(timer)'\nretries = 3\n\n" + release},
		{before: "", after: release},
		{before: "[profile.ci]\nflaky-result = \"pass\"\n"},
		{before: "[profile]\nci = { retries = 2 }\n"},
		{before: "profile.ci.retries = 2\n"},
		{before: "[profile.ci]\njunit.path = \"other.xml\"\n"},
		{before: "note = \"\"\"\n[profile.ci]\n\"\"\"\n"},
	} {
		merged, ok := templateMergeToml(row.before, release)
		if ok != (row.after != "") || merged != row.after {
			t.Errorf("%q merges to %t %q", row.before, ok, merged)
		}
		if !ok {
			continue
		}
		if again, ok := templateMergeToml(merged, release); !ok || again != merged {
			t.Errorf("%q merges twice to %q", row.before, again)
		}
	}
}
