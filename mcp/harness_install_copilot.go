//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"fmt"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar"
)

// The user-scoped design projection (DESIGN §16.7, QD-1594). The MCP entry and plain skills have file plans.
// The dedicated hook file will require an exact byte hash once its command schema is available (QD-1592).
type copilotInstallProjection struct {
	mcpEntry          *HarnessFilePlan
	skills            []*HarnessFilePlan
	hooksPath         string
	hookConfigVersion int
	hookArgs          []string
	hookEvents        []string
}

// Previews the documented user files. The hook command is represented as arguments pending a file schema.
func projectCopilotInstall(args *HarnessInstallArgs) (*copilotInstallProjection, error) {
	if args == nil || args.Harness != copilotHookHarness {
		return nil, harnessConfigError("a Copilot CLI projection requires Copilot CLI install arguments")
	}
	if args.ProjectDirectory != "" {
		return nil, harnessConfigError("Copilot CLI --project is unavailable. The design specifies the user form")
	}
	if !filepath.IsAbs(args.Home) || !filepath.IsAbs(args.UrPath) {
		return nil, harnessConfigError("the home directory and ur's path must be absolute")
	}
	if args.Ingest == nil || args.CloudKeyFile != "" || args.Telemetry != nil || args.Gateway != nil {
		return nil, harnessConfigError("the Copilot CLI projection requires ingest settings and a plain user install")
	}
	if args.Agent != "" {
		if _, err := sidecar.ParseSidecarAgent(args.Agent); err != nil {
			return nil, err
		}
	}
	template := newHarnessTemplate(copilotHookHarness, args.UrPath, args.Agent, args.Instance, nil, args.Ingest)
	template.skillEnclave = args.Enclave
	template.supportSkill = args.SupportSkill

	configDirectory := filepath.Join(args.Home, ".copilot")
	mcpFile := &harnessFile{
		path: filepath.Join(configDirectory, "mcp-config.json"),
		mode: harnessFileMode(""),
		kind: &copilotMcpEntryFile{},
	}
	mcpEntry, err := planHarnessFile(mcpFile, template, args.Ingest)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", mcpFile.path, err)
	}
	hookArgs := []string{template.urPath, "hook", copilotHookHarness}
	if template.instance != "" {
		hookArgs = append(hookArgs, "--instance", template.instance)
	}
	if args.RecordRequired {
		hookArgs = append(hookArgs, HarnessHookRequiredFlag)
	}
	projection := &copilotInstallProjection{
		mcpEntry:          mcpEntry,
		hooksPath:         filepath.Join(configDirectory, "hooks", "ur.json"),
		hookConfigVersion: copilotHookConfigVersion,
		hookArgs:          hookArgs,
		hookEvents:        slices.Clone(copilotHookEvents),
	}
	for _, file := range harnessSkillFiles(harnessAgentsSkillDirectory(args.Home, ""), "", template) {
		plan, err := planHarnessFile(file, template, args.Ingest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		projection.skills = append(projection.skills, plan)
	}
	return projection, nil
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
	args := template.mcpArgs()
	// The relay identifies Copilot CLI even when its adapter is absent from the release registry.
	if len(args) < 2 || args[1] != "--harness" {
		args = slices.Insert(args, 1, "--harness", copilotHookHarness)
	}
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
