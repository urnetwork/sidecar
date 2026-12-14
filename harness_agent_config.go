//go:build !ios_extension && !sidecar_http

// The Harness and MCP use the same agent-config paths for shared writes and deletes (§16.5).

package sidecar

import (
	"slices"
	"strings"
)

// Whether a file instructs a harness. Compare raw evs names joined by / exactly, even in a nested project.
// The callers check the repo and validate the path before deciding whether an approval is required.
func SidecarAgentConfigPath(ingest *SidecarIngestSettings, path string) bool {
	if ingest == nil || path == "" || strings.HasSuffix(path, "/") {
		return false
	}
	for _, entry := range ingest.AgentConfigPaths {
		if prefix, ok := strings.CutSuffix(path, entry); ok && (prefix == "" || strings.HasSuffix(prefix, "/")) {
			return true
		}
	}
	for _, hooks := range ingest.AgentConfigHookDirectories {
		if strings.HasPrefix(path, hooks+"/") || strings.Contains(path, "/"+hooks+"/") {
			return true
		}
	}

	// Only directories count. A project may keep its skills several levels below a harness directory.
	inConfig := false
	for {
		directory, rest, ok := strings.Cut(path, "/")
		if !ok {
			return false
		}
		if !inConfig {
			inConfig = slices.Contains(ingest.AgentConfigDirectories, directory)
		} else if slices.Contains(ingest.AgentConfigContentDirectories, directory) {
			return true
		}
		path = rest
	}
}
