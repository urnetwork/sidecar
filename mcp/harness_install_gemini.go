//go:build !js && !ios && !android && !sdk_mobile_bind

// Gemini CLI's documented user settings and Agent Skills layout (§16.7). The preview remains private until the
// hook wire format and release conformance are available (QD-1592 and QD-1589).

package mcp

import (
	"fmt"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar"
)

// The documented portion of a Gemini installation, without a seal or a write operation.
type geminiInstallDraft struct {
	files       []*HarnessFilePlan
	hookCommand string
	hookEvents  []string
	trustNote   string
}

// Previews the MCP entry and plain skill in a user home. Existing hooks and trust choices remain the user's.
func planGeminiInstallDraft(args *HarnessInstallArgs) (*geminiInstallDraft, error) {
	if args == nil || args.Ingest == nil {
		return nil, harnessConfigError("the Gemini CLI preview requires ingest settings")
	}
	if args.ProjectDirectory != "" {
		return nil, harnessConfigError("Gemini CLI accepts a user install only, without --project")
	}
	if !filepath.IsAbs(args.Home) || !filepath.IsAbs(args.UrPath) {
		return nil, harnessConfigError("the home and ur executable must be absolute paths")
	}
	if args.Agent != "" {
		if _, err := sidecar.ParseSidecarAgent(args.Agent); err != nil {
			return nil, err
		}
	}
	if args.Instance != "" {
		if _, err := sidecar.SidecarInstanceName(args.Instance); err != nil {
			return nil, err
		}
	}
	template := newHarnessTemplate(geminiHookHarness, args.UrPath, args.Agent, args.Instance, nil, args.Ingest)
	template.recordRequired = args.RecordRequired
	template.skillEnclave = args.Enclave
	template.supportSkill = args.SupportSkill
	settings := &harnessFile{
		path: filepath.Join(args.Home, ".gemini", "settings.json"),
		mode: harnessFileMode(""),
		kind: &geminiSettingsDraftFile{},
	}
	files := append([]*harnessFile{settings}, harnessSkillFiles(harnessAgentsSkillDirectory(args.Home, ""), "", template)...)
	draft := &geminiInstallDraft{
		hookCommand: template.hookCommand(),
		hookEvents:  slices.Clone(geminiDesignHookEvents),
		trustNote:   "Gemini CLI connects MCP servers only in folders you trust.",
	}
	for _, file := range files {
		plan, err := planHarnessFile(file, template, args.Ingest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		draft.files = append(draft.files, plan)
	}
	return draft, nil
}

// The draft only previews the documented stdio MCP entry. Checking or sealing the file also needs the hook schema.
type geminiSettingsDraftFile struct{}

// Each protected configuration operation awaits the same hook schema.
var errGeminiHookSettingsUnspecified = harnessConfigError("Gemini CLI hook configuration schema is unavailable")

// A preview conveys no protected configuration authority.
func (*geminiSettingsDraftFile) template(*harnessTemplate) (any, error) {
	return nil, errGeminiHookSettingsUnspecified
}

// An entry alone cannot attest the configuration's protection.
func (*geminiSettingsDraftFile) extract([]byte, *harnessTemplate, int) (any, error) {
	return nil, errGeminiHookSettingsUnspecified
}

// The protected configuration check requires the hook schema to judge competing entries.
func (*geminiSettingsDraftFile) competing([]byte, *harnessTemplate, int) (int, error) {
	return 0, errGeminiHookSettingsUnspecified
}

// Edits only mcpServers.ur, with the documented harness id in the MCP entry's arguments.
func (*geminiSettingsDraftFile) nextEdit(content []byte, template *harnessTemplate, maxDepth int) (*harnessEdit, error) {
	entry := &harnessMcpEntry{
		Command: template.urPath,
		Args:    slices.Insert(template.mcpArgs(), 1, "--harness", geminiHookHarness),
	}
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return harnessNewDocument(content, &harnessMcpServers{McpServers: map[string]*harnessMcpEntry{urMcpServerName: entry}})
	}
	if root.kind != harnessJsonObject {
		return nil, harnessConfigError("the document is no object")
	}
	servers, err := root.member("mcpServers")
	if err != nil {
		return nil, err
	}
	if servers == nil {
		return harnessJsonAddMember(content, root, "mcpServers", map[string]*harnessMcpEntry{urMcpServerName: entry})
	}
	if servers.value.kind != harnessJsonObject {
		return nil, harnessConfigError("mcpServers is no object")
	}
	ur, err := servers.value.member(urMcpServerName)
	if err != nil {
		return nil, err
	}
	if ur == nil {
		return harnessJsonAddMember(content, servers.value, urMcpServerName, entry)
	}
	if same, err := harnessJsonSame(content, ur.value, entry); err != nil || same {
		return nil, err
	}
	return harnessJsonReplace(content, ur.value, entry)
}
