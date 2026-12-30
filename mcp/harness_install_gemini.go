//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Gemini CLI's install (§16.7's table; owner decision 819; the lane's reading of §16.7's names, QD-1592 and QD-1784),
// dark until a live conformance run passes (QD-1589): Ingest.InstallHarnesses does not hold gemini, so
// PlanHarnessInstall refuses it as not in this release, and a run with a release list that holds it (the live
// conformance run's) writes:
//
//	MCP entry  mcpServers.ur in ~/.gemini/settings.json, as `gemini mcp add -s user` writes it: {"command": <ur>,
//	           "args": ["mcp", ...]}, no transport named. Gemini CLI connects MCP servers only in a folder the
//	           person trusts, which the install says (HarnessInstallNote)
//	ask        no rule in a file: BeforeTool answers ask for ur's outward tools, from the catalog built into the ur
//	           binary (GeminiHookAnswer), so the hook entry is the ask
//	hooks      the same file's hooks, in Claude Code's settings shape (the reading): SessionStart, BeforeAgent,
//	           BeforeModel, BeforeTool, AfterTool, AfterModel, AfterAgent and SessionEnd, each one group with no
//	           matcher, so it covers every tool, holding one {"type": "command", "command": <ur> hook gemini} entry.
//	           No timeout is written: no Gemini hook waits on a presence prompt, since its hooks never allow, and ur
//	           hook exits within Ingest.HookExitTimeout, or Ingest.HookTaskTimeout at an AfterAgent a task waits for. hooksConfig.enabled, which turns every hook in the file off,
//	           is the person's: the install writes nothing about it, and a run whose hooks stopped is tainted by the
//	           missing coverage, as any stopped hook is
//	fail-closed Gemini CLI documents no fail-closed setting, so under record_required --required's exit 2 is the
//	           form, blocking a BeforeTool only while the hook runs, as Codex's (§16.7); `ur status` says so
//	skills     the plain skill files under ~/.agents/skills, which Gemini CLI reads (harness_install_skill.go)
//	--project  refused, naming the user form, until §16.7 names Gemini CLI's project files (QD-1594)
//	exporter   none: §16.7 names no exporter of Gemini CLI's, so no telemetry pair is drawn for it and its model
//	           calls are not recorded (harness_telemetry.go)
//
// What the seal hashes of settings.json, one file and one entries hash: mcpServers.ur as the file holds it, and per
// event each of this ur's hook entries with its group's matcher, sorted by their canonical bytes. A trust flag or tool
// list a person adds inside ur's entry, the permissions-like widening Gemini CLI's entry allows, changes that hash;
// another's BeforeTool hook whose matcher covers ur's tools, in this file or in a session's project's
// .gemini/settings.json, can answer before ur's does, so it counts as competing. An edit anywhere else in the file,
// hooksConfig among them, changes nothing.

package mcp

import (
	"fmt"
	"path/filepath"
)

// Gemini CLI's install.
type geminiInstallAdapter struct{}

// The events ur hooks in Gemini CLI, in the order they are written, none with a matcher.
var geminiHookEvents = []harnessHookEvent{
	{name: "SessionStart", start: true},
	{name: "BeforeAgent"},
	{name: "BeforeModel"},
	{name: geminiAnsweringEvent},
	{name: "AfterTool"},
	{name: "AfterModel"},
	{name: "AfterAgent"},
	{name: "SessionEnd"},
}

// The user's settings file under home.
func (self *geminiInstallAdapter) files(home string, projectDirectory string) []*harnessFile {
	return []*harnessFile{
		{path: filepath.Join(home, ".gemini", "settings.json"), mode: harnessFileMode(""), kind: &geminiSettingsFile{}},
	}
}

// Gemini CLI reads Agent Skills under ~/.agents/skills.
func (self *geminiInstallAdapter) skillDirectory(home string, projectDirectory string) string {
	return harnessAgentsSkillDirectory(home, projectDirectory)
}

// A session's project settings, where another's BeforeTool hook counts as competing at SessionStart.
func (self *geminiInstallAdapter) projectSettingsFiles(cwd string) []*harnessFile {
	return []*harnessFile{
		{path: filepath.Join(cwd, ".gemini", "settings.json"), kind: &geminiSettingsFile{}},
	}
}

// DESIGN-COMPUTE §2.8's fills for gemini, which the install's who-reads line names (§47.7, D-FL-4).
func (self *geminiInstallAdapter) words() harnessWords {
	return harnessWords{harness: "Gemini CLI", vendor: "Google", readers: "Google"}
}

// --project is refused until §16.7 names Gemini CLI's project files (QD-1594).
func (self *geminiInstallAdapter) projectRefusal() error {
	return fmt.Errorf("%w: Gemini CLI takes a user install only, `ur install gemini` without --project: §16.7 names no "+
		"project files of Gemini CLI's yet", ErrHarnessProjectUnsupported)
}

// Gemini CLI's ~/.gemini/settings.json: ur's MCP entry and ur's hooks, one file.
type geminiSettingsFile struct{}

// The MCP entry's part, no transport named.
func (self *geminiSettingsFile) mcp() *harnessMcpEntryFile {
	return &harnessMcpEntryFile{}
}

// The hooks' part, Claude Code's settings shape with no ask rule and no exporter.
func (self *geminiSettingsFile) hooks() *harnessHooksFile {
	return &harnessHooksFile{events: geminiHookEvents}
}

// The sealed shape: {"mcpServers": {"ur": entry}, "hooks": {event: [{matcher, hook}, ...]}}.
func (self *geminiSettingsFile) template(template *harnessTemplate) (any, error) {
	entry, err := self.mcp().template(template)
	if err != nil {
		return nil, err
	}
	hooks, err := self.hooks().template(template)
	if err != nil {
		return nil, err
	}
	return geminiSettingsSealed(entry, hooks)
}

// One sealed value of the MCP entry's and the hooks' parts.
func geminiSettingsSealed(entry any, hooks any) (any, error) {
	sealedHooks, ok := hooks.(map[string]any)
	if !ok {
		return nil, harnessConfigError("the hooks' part is no object")
	}
	return map[string]any{
		"mcpServers": map[string]any{urMcpServerName: entry},
		"hooks":      sealedHooks["hooks"],
	}, nil
}

// The MCP entry's edits first, then the hooks', each leaving every other byte as it is.
func (self *geminiSettingsFile) nextEdit(content []byte, template *harnessTemplate, maxDepth int) (*harnessEdit, error) {
	if edit, err := self.mcp().nextEdit(content, template, maxDepth); edit != nil || err != nil {
		return edit, err
	}
	return self.hooks().nextEdit(content, template, maxDepth)
}

func (self *geminiSettingsFile) extract(content []byte, template *harnessTemplate, maxDepth int) (any, error) {
	entry, err := self.mcp().extract(content, template, maxDepth)
	if err != nil {
		return nil, err
	}
	hooks, err := self.hooks().extract(content, template, maxDepth)
	if err != nil {
		return nil, err
	}
	return geminiSettingsSealed(entry, hooks)
}

// Every BeforeTool entry that is not this ur's in a group whose matcher covers one of ur's outward tools, as their
// mcp__ur__<tool> names read (the reading's, harnessMatcherCoversUr): it can answer for a ur tool before ur's own hook
// does (QD-103). A group of another shape is not one ur can read, so it counts.
func (self *geminiSettingsFile) competing(content []byte, template *harnessTemplate, maxDepth int) (int, error) {
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return 0, err
	}
	events := root.get("hooks")
	if events == nil || events.kind != harnessJsonObject {
		return 0, nil
	}
	count := 0
	for _, member := range events.members {
		if member.key != geminiAnsweringEvent || member.value.kind != harnessJsonArray {
			continue
		}
		for _, group := range member.value.elements {
			if group.kind != harnessJsonObject {
				count += 1
				continue
			}
			matcher := ""
			if node := group.get("matcher"); node != nil && node.kind == harnessJsonString {
				matcher = node.text
			}
			if !harnessMatcherCoversUr(matcher, template.outwardTools) {
				continue
			}
			entries := group.get("hooks")
			if entries == nil || entries.kind != harnessJsonArray {
				continue
			}
			for _, entry := range entries.elements {
				command := entry.get("command")
				if command == nil || command.kind != harnessJsonString || !template.ownsCommand(command.text) {
					count += 1
				}
			}
		}
	}
	return count, nil
}

var (
	_ harnessInstallAdapter = (*geminiInstallAdapter)(nil)
	_ harnessProjectRefuser = (*geminiInstallAdapter)(nil)
	_ harnessFileKind       = (*geminiSettingsFile)(nil)
)
