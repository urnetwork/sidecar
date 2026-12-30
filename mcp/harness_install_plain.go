//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Entries that start plain ur as an MCP server. Plain ur spoke MCP on a pipe until CO-257, and prints its help now, so a
// harness with such an entry finds no server. ur install has always written ur mcp: these are a person's own, which ur
// doctor names and nothing here changes.

package mcp

import (
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// An MCP server in a harness's own settings that starts ur and gives it no command.
type HarnessPlainUr struct {
	Path string
	// Its name there.
	Server string
	// It has the name of ur install's own entry, which takes its place.
	Replaced bool
}

// Those of a harness's files under home, by file and name. A file that doesn't read has none: the harness itself says so.
func HarnessPlainUrServers(harness string, home string, locations HarnessInstallLocations, ingest *sidecar.SidecarIngestSettings) []*HarnessPlainUr {
	adapter, ok := harnessInstallAdapters[harness]
	if !ok || locations.check(harness, "", nil) != nil {
		return nil
	}
	found := []*HarnessPlainUr{}
	for _, file := range locations.files(adapter, home, "") {
		content, _, exists, err := harnessReadFile(file.path, ingest)
		if err != nil || !exists {
			continue
		}
		servers := harnessServersOf(file.path, content, ingest.HarnessConfigDepthCount)
		names := []string{}
		for name, server := range servers {
			if harnessStartsPlainUr(server) {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			found = append(found, &HarnessPlainUr{Path: file.path, Server: name, Replaced: name == urMcpServerName})
		}
	}
	return found
}

// The MCP servers of a settings file, by name: mcpServers of JSON, and the tables under mcp_servers of TOML.
func harnessServersOf(path string, content []byte, maxDepth int) map[string]map[string]any {
	servers := map[string]map[string]any{}
	if !strings.HasSuffix(path, ".toml") {
		root, err := harnessParseJson(content, maxDepth)
		if err != nil {
			return nil
		}
		value, err := harnessJsonValue(content, root.get("mcpServers"))
		if err != nil {
			return nil
		}
		members, _ := value.(map[string]any)
		for name, member := range members {
			if server, ok := member.(map[string]any); ok {
				servers[name] = server
			}
		}
		return servers
	}
	document, err := harnessParseToml(content, maxDepth)
	if err != nil {
		return nil
	}
	for _, table := range document.tables {
		for _, value := range table.values {
			keys := slices.Concat(table.keys, value.keys)
			if !keys.hasPrefix(codexServerKeys[0]) || len(keys) != 2 && len(keys) != 3 {
				continue
			}
			if len(keys) == 2 {
				if server, ok := value.value.(map[string]any); ok {
					servers[keys[1]] = server
				}
				continue
			}
			if servers[keys[1]] == nil {
				servers[keys[1]] = map[string]any{}
			}
			servers[keys[1]][keys[2]] = value.value
		}
	}
	return servers
}

// Whether a server's command is ur and its arguments name none of ur's commands.
func harnessStartsPlainUr(server map[string]any) bool {
	command, _ := server["command"].(string)
	name := command[strings.LastIndexAny(command, `/\`)+1:]
	if strings.TrimSuffix(strings.ToLower(name), ".exe") != "ur" {
		return false
	}
	args, _ := server["args"].([]any)
	for at := 0; at < len(args); at += 1 {
		word, _ := args[at].(string)
		if word == "--instance" {
			at += 1
		} else if !strings.HasPrefix(word, "--instance=") {
			return false
		}
	}
	return true
}
