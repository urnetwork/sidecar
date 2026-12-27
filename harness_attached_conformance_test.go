//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Verify delivery order and fallback when a pinned path fails conformance.
package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// Exercise the actual offer selector for every documented rank. A failed
// path cannot be chosen again even if it is the only one a session offers.
func TestAttachedPathFailTurnsOff(t *testing.T) {
	manifest, err := parseAttachedPaths(attachedRelease)
	if err != nil {
		t.Fatal(err)
	}
	// a release that names them all, so each one's order is read
	manifest.Launch = []string{"codex", "claude", "grok", "agy", "gemini", "copilot"}
	for _, binary := range manifest.Launch {
		paths := attachedPaths(binary)
		offered := slices.Clone(paths)
		slices.Reverse(offered)
		offered = append([]string{"unreviewed"}, offered...)
		versions := map[string]bool{}
		for _, row := range manifest.Paths {
			if row.Binary == binary {
				versions[row.Version] = true
			}
		}
		if len(versions) == 0 {
			t.Fatal(binary, "missing release")
		}
		for version := range versions {
			for _, row := range manifest.Paths {
				if row.Binary == binary && row.Version == version {
					row.State = "pass"
					row.Commit = strings.Repeat("a", 40)
				}
			}
			for _, path := range paths {
				if got := manifest.selectPath(binary, version, offered); got != path {
					t.Fatalf("%s %s selected %s before %s", binary, version, got, path)
				}
				for _, row := range manifest.Paths {
					if row.Binary == binary && row.Version == version && row.Path == path {
						row.State = "fail"
						row.Commit = ""
					}
				}
				if got := manifest.selectPath(binary, version, []string{path}); got != "" {
					t.Fatal(binary, "reselected failed path", got)
				}
			}
			if got := manifest.selectPath(binary, version, offered); got != "" {
				t.Fatal(binary, "no approved path remains", got)
			}
		}
	}
}
