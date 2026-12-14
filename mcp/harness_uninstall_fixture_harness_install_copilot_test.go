//go:build sidecar_testhooks && (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind

package mcp

import (
	"path/filepath"
	"slices"
)

// Copilot CLI's user-scoped files (§16.7). The MCP entry is sealed by its contents and the dedicated hook file by
// its bytes, using the same whole-file representation as the gateway's own files. Skills are plain (QD-1643).
type copilotInstallAdapter struct{}

// The files named by the user-scoped install, in seal order.
func (self *copilotInstallAdapter) files(home string, projectDirectory string) []*harnessFile {
	directory := filepath.Join(home, ".copilot")
	mode := harnessFileMode("")
	// §16.7 gives the file version and event names. The command entry's format is still open (QD-1592).
	// The shared planner requires the hook file before it can return a plan for the relay.
	renderHooks := func(*harnessTemplate) ([]byte, error) {
		return nil, harnessConfigError("Copilot CLI's version %d hook command format is unavailable", copilotHookConfigVersion)
	}
	return []*harnessFile{
		{path: filepath.Join(directory, "mcp-config.json"), mode: mode, kind: &copilotMcpEntryFile{}},
		{path: filepath.Join(directory, "hooks", "ur.json"), mode: mode, kind: &harnessGatewayOwnFile{render: renderHooks}},
	}
}

// The user's Agent Skills directory.
func (self *copilotInstallAdapter) skillDirectory(home string, projectDirectory string) string {
	return harnessAgentsSkillDirectory(home, "")
}

// §16.7 specifies user files only.
func (self *copilotInstallAdapter) projectSettingsFiles(cwd string) []*harnessFile {
	return nil
}

// Copilot CLI requires a tools declaration. The daemon's mcp_mail switch enforces mail access (QD-1658).
type copilotMcpEntry struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Tools   []string `json:"tools"`
}

type copilotMcpEntryFile struct {
	harnessMcpEntryFile
}

func (self *copilotMcpEntryFile) entry(template *harnessTemplate) copilotMcpEntry {
	// The relay identifies Copilot CLI independently of clientInfo.
	args := slices.Insert(template.mcpArgs(), 1, "--harness", copilotHookHarness)
	return copilotMcpEntry{Command: template.urPath, Args: args, Tools: []string{"*"}}
}

func (self *copilotMcpEntryFile) template(template *harnessTemplate) (any, error) {
	return self.entry(template), nil
}

func (self *copilotMcpEntryFile) nextEdit(content []byte, template *harnessTemplate, maxDepth int) (*harnessEdit, error) {
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return nil, err
	}
	servers, entry, err := copilotMcpNodes(root)
	if err != nil {
		return nil, err
	}
	want := self.entry(template)
	switch {
	case root == nil:
		return harnessNewDocument(content, map[string]any{"mcpServers": map[string]any{urMcpServerName: want}})
	case servers == nil:
		return harnessJsonAddMember(content, root, "mcpServers", map[string]any{urMcpServerName: want})
	case entry == nil:
		return harnessJsonAddMember(content, servers, urMcpServerName, want)
	}
	same, err := harnessJsonSame(content, entry, want)
	if err != nil || same {
		return nil, err
	}
	return harnessJsonReplace(content, entry, want)
}

func (self *copilotMcpEntryFile) extract(content []byte, template *harnessTemplate, maxDepth int) (any, error) {
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return nil, err
	}
	_, entry, err := copilotMcpNodes(root)
	if err != nil {
		return nil, err
	}
	return harnessJsonValue(content, entry)
}

// Locates the owned slot and rejects ambiguous keys on the owned path before comparing or hashing it.
func copilotMcpNodes(root *harnessJsonNode) (*harnessJsonNode, *harnessJsonNode, error) {
	if root == nil {
		return nil, nil, nil
	}
	if root.kind != harnessJsonObject {
		return nil, nil, harnessConfigError("the document is no object")
	}
	servers, err := root.member("mcpServers")
	if err != nil || servers == nil {
		return nil, nil, err
	}
	if servers.value.kind != harnessJsonObject {
		return nil, nil, harnessConfigError("mcpServers is no object")
	}
	entry, err := servers.value.member(urMcpServerName)
	if err != nil || entry == nil {
		return servers.value, nil, err
	}
	keys := map[string]struct{}{}
	for _, member := range entry.value.members {
		if _, duplicate := keys[member.key]; duplicate {
			return nil, nil, harnessConfigError("the ur server has a duplicate member")
		}
		keys[member.key] = struct{}{}
	}
	return servers.value, entry.value, nil
}
