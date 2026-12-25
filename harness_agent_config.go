//go:build !ios_extension && !sidecar_http

// The Harness and MCP use the same agent-config paths for shared writes and deletes (§16.5).

package sidecar

import (
	"slices"
	"strings"
)

// Whether a file instructs a harness. evs names are joined by / and compared whole, even in a nested project, but
// without their case: the repo keeps claude.md apart from CLAUDE.md, while a member's Mac or Windows disk opens the one
// as the other, so either instructs that member's harness.
// The callers check the repo and validate the path before deciding whether an approval is required.
func SidecarAgentConfigPath(ingest *SidecarIngestSettings, path string) bool {
	if ingest == nil || path == "" || strings.HasSuffix(path, "/") {
		return false
	}
	names := strings.Split(path, "/")
	for _, entry := range ingest.AgentConfigPaths {
		entryNames := strings.Split(entry, "/")
		if tail := len(names) - len(entryNames); 0 <= tail && slices.EqualFunc(names[tail:], entryNames, strings.EqualFold) {
			return true
		}
	}
	directories := names[:len(names)-1]
	for _, hooks := range ingest.AgentConfigHookDirectories {
		hookNames := strings.Split(hooks, "/")
		for start := 0; start+len(hookNames) <= len(directories); start += 1 {
			if slices.EqualFunc(directories[start:start+len(hookNames)], hookNames, strings.EqualFold) {
				return true
			}
		}
	}

	// Only directories count. A project may keep its skills several levels below a harness directory.
	named := func(list []string, directory string) bool {
		return slices.ContainsFunc(list, func(name string) bool { return strings.EqualFold(name, directory) })
	}
	inConfig := false
	for _, directory := range directories {
		if !inConfig {
			inConfig = named(ingest.AgentConfigDirectories, directory)
		} else if named(ingest.AgentConfigContentDirectories, directory) {
			return true
		}
	}
	return false
}
