//go:build !js && !ios && !android && !sdk_mobile_bind

// Copilot CLI's install (§16.7's table; owner decision 819; the lane's reading of §16.7's names, QD-1592 and
// QD-1824), dark until a live conformance run passes (QD-1589):
// Ingest.InstallHarnesses does not hold copilot, so PlanHarnessInstall refuses it as not in this release, and a run
// with a release list that holds it (the live conformance run's) writes:
//
//	MCP entry  mcpServers.ur in ~/.copilot/mcp-config.json, as `copilot mcp add` writes it, with the tools member
//	           §16.7 requires: {"command": <ur>, "args": ["mcp", "--harness", "copilot", ...], "tools": ["*"]}. The
//	           entry names its harness (DESIGN-COMPUTE §7.12's `ur mcp --harness <binary>`), so the relay's hello
//	           names Copilot CLI. tools is ["*"] always: one daemon-enforced mcp_mail switch keeps mail and calendars
//	           from every harness (QD-1658, S-REACH-4), so no install leaves a mail tool out
//	ask        no rule in a file: preToolUse answers ask for ur's outward tools, from the catalog built into the ur
//	           binary (CopilotHookAnswer), so the hook entry is the ask
//	hooks      ~/.copilot/hooks/ur.json, a file of ur's whole at version 1, in the shape §16.7's `version: 1`
//	           points at (the reading): {"version": 1, "hooks": {<event>: [{"type": "command", "bash": <ur hook
//	           copilot>}]}} for each of §16.7's eight events, no timeout, since ur hook exits within
//	           Ingest.HookExitTimeout. Sealed as a whole file by its bytes, as the gateway's own files are: any edit to
//	           it reads changed, and the install writes ur's rendering over whatever stands
//	fail-closed Copilot CLI documents no fail-closed setting, so under record_required --required's exit 2 is the
//	           form, blocking a preToolUse only while the hook runs, as Codex's (§16.7); `ur status` says so
//	skills     the plain skill files under ~/.agents/skills, which Copilot CLI reads (harness_install_skill.go).
//	           Organization settings may turn its skills off or require consent for them: the server instructions are
//	           the backstop, and the install says nothing more
//	--project  refused, naming the user form, until §16.7 names Copilot CLI's project files (QD-1594)
//	exporter   none: §16.7 names no exporter of Copilot CLI's, so no telemetry pair is drawn for it and its model
//	           calls are not recorded (harness_telemetry.go)
//
// What the seal hashes: mcpServers.ur as mcp-config.json holds it, and hooks/ur.json's bytes. A member a person adds
// inside ur's entry, a narrowed tools list among them, changes the first; any edit to ur.json the second. Another's
// entry in mcp-config.json, or an edit elsewhere in it, changes nothing. Neither file holds another's hook that could
// answer for a ur tool, and §16.7 names no project settings file of Copilot CLI's, so no entry counts as competing; a
// hooks file of the person's own beside ur.json is not one of ur's files, and is not read (a reading, until §16.7
// names how Copilot CLI combines its hooks files).

package mcp

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Copilot CLI's install.
type copilotInstallAdapter struct{}

// The directory Copilot CLI's user files sit in under home, and the hooks file of ur's in it.
const (
	copilotConfigDirectoryName = ".copilot"
	copilotMcpConfigFileName   = "mcp-config.json"
	copilotHooksDirectoryName  = "hooks"
	copilotHooksFileName       = "ur.json"
)

// The user's MCP config and ur's hooks file under home.
func (self *copilotInstallAdapter) files(home string, projectDirectory string) []*harnessFile {
	directory := filepath.Join(home, copilotConfigDirectoryName)
	return []*harnessFile{
		{path: filepath.Join(directory, copilotMcpConfigFileName), mode: harnessFileMode(""), kind: &copilotMcpEntryFile{}},
		{path: filepath.Join(directory, copilotHooksDirectoryName, copilotHooksFileName), mode: harnessFileMode(""), kind: newCopilotHooksFile()},
	}
}

// Copilot CLI reads Agent Skills under ~/.agents/skills (§16.7's skills paragraph).
func (self *copilotInstallAdapter) skillDirectory(home string, projectDirectory string) string {
	return harnessAgentsSkillDirectory(home, projectDirectory)
}

// §16.7 names no project settings file of Copilot CLI's, so a session's working directory adds none.
func (self *copilotInstallAdapter) projectSettingsFiles(cwd string) []*harnessFile {
	return nil
}

// DESIGN-COMPUTE §2.8's fills for copilot, which the install's who-reads line names (§47.7, D-FL-4).
func (self *copilotInstallAdapter) words() harnessWords {
	return harnessWords{harness: "Copilot CLI", vendor: "GitHub", readers: "GitHub, and for another company's model, that company"}
}

// --project is refused until §16.7 names Copilot CLI's project files (QD-1594).
func (self *copilotInstallAdapter) projectRefusal() error {
	return fmt.Errorf("%w: Copilot CLI takes a user install only, `ur install copilot` without --project: §16.7 names no "+
		"project files of Copilot CLI's yet", ErrHarnessProjectUnsupported)
}

// Copilot CLI requires a tools declaration. The daemon's mcp_mail switch governs mail access (QD-1658).
type copilotMcpEntry struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Tools   []string `json:"tools"`
}

// Copilot CLI's mcp-config.json: mcpServers.ur alone.
type copilotMcpEntryFile struct {
	harnessMcpEntryFile
}

// The entry: ur mcp naming its harness, then its agent and instance, every tool declared.
func (self *copilotMcpEntryFile) entry(template *harnessTemplate) copilotMcpEntry {
	args := template.mcpArgs()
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

// ~/.copilot/hooks/ur.json: ur's whole, its bytes the rendering's, sealed by their SHA-256 as the gateway's own files
// are (harnessGatewayOwnFile).
type copilotHooksFile struct {
	harnessGatewayOwnFile
}

func newCopilotHooksFile() *copilotHooksFile {
	return &copilotHooksFile{harnessGatewayOwnFile: harnessGatewayOwnFile{render: renderCopilotHooks}}
}

// One hook entry, as the reading writes it: a command run by bash.
type copilotHookEntry struct {
	Type string `json:"type"`
	Bash string `json:"bash"`
}

// The hooks file's bytes for template: version 1, then each of §16.7's events in order, each one entry running
// `ur hook copilot` by ur's absolute path, its instance and, in the fail-closed form, --required.
func renderCopilotHooks(template *harnessTemplate) ([]byte, error) {
	entry, err := harnessJsonEncode(&copilotHookEntry{Type: "command", Bash: template.hookCommand()}, "      ", "  ")
	if err != nil {
		return nil, err
	}
	text := strings.Builder{}
	fmt.Fprintf(&text, "{\n  \"version\": %d,\n  \"hooks\": {\n", copilotHookConfigVersion)
	for i, event := range copilotHookEvents {
		name, err := harnessJsonEncode(event, "", "")
		if err != nil {
			return nil, err
		}
		text.WriteString("    " + name + ": [\n      " + entry + "\n    ]")
		if i+1 < len(copilotHookEvents) {
			text.WriteString(",")
		}
		text.WriteString("\n")
	}
	text.WriteString("  }\n}\n")
	return []byte(text.String()), nil
}

var (
	_ harnessInstallAdapter = (*copilotInstallAdapter)(nil)
	_ harnessProjectRefuser = (*copilotInstallAdapter)(nil)
	_ harnessFileKind       = (*copilotMcpEntryFile)(nil)
	_ harnessFileKind       = (*copilotHooksFile)(nil)
)
