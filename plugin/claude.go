// The private preview installed by ur. Its files confer no vendor
// registration, release approval or authority to start a session.
package plugin

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
)

//go:embed all:claude
var claude embed.FS

// Return the ordered inventory used by the install, seal and removal.
func ClaudeFiles() []string {
	return []string{".claude-plugin/plugin.json", ".mcp.json", "mod.js", "monitor.json"}
}

// Substitute only complete JSON values. The executable, agent and
// instance are arguments, never interpolated into shell source.
func ClaudeFile(name string, executable string, args []string) ([]byte, error) {
	data, err := claude.ReadFile("claude/" + name)
	if err != nil || name != ".mcp.json" && name != "monitor.json" {
		return data, err
	}
	command, err := json.Marshal(executable)
	if err != nil {
		return nil, err
	}
	argv, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	pathSlot, argsSlot := []byte(`"{{ur}}"`), []byte(`["{{args}}"]`)
	before, rest, ok := bytes.Cut(data, pathSlot)
	between, after, found := bytes.Cut(rest, argsSlot)
	if !ok || !found {
		return nil, errors.New("invalid Claude plugin command template")
	}
	return bytes.Join([][]byte{before, command, between, argv, after}, nil), nil
}
