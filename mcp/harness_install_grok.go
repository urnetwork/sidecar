//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Grok Build (formerly Cursor) uses Cursor's install files (§16.7's table; https://cursor.com/docs/agent/hooks and /docs/context/mcp, read for §16.7 on
// 2026-11-03 and 2026-11-05):
//
//	MCP entry  mcpServers.ur in ~/.cursor/mcp.json, or .cursor/mcp.json with --project: {"command": <ur>, "args":
//	           ["mcp", ...]}
//	ask        no rule in a file: beforeMCPExecution answers ask for ur's outward tools, from the catalog built into
//	           the ur binary (GrokHookAnswer), so the hook entry is the ask
//	hooks      ~/.cursor/hooks.json, version 1: beforeMCPExecution, with Ingest.PermissionHookTimeout since it may
//	           wait on a presence prompt (plan-MCP-presence-hook-timing), afterShellExecution, afterMCPExecution and
//	           afterFileEdit, each a list of {command} entries, no matcher
//	exporter   none: Cursor documents no OpenTelemetry exporter setting, in its settings, mcp.json or hooks.json, so
//	           ur writes no telemetry settings for it and draws no telemetry pair (QD-822), and a Cursor run's model
//	           calls are not recorded; its coverage names no model-call source, which RECORD.md 13.1 says it shows
//
// What the seal hashes of hooks.json: its version, and per event each of this ur's entries, sorted by their canonical
// bytes. Another's beforeMCPExecution entry can answer before ur's does, so it counts as competing.

package mcp

import (
	"path/filepath"
)

// Grok Build's install.
type grokInstallAdapter struct{}

// The events ur hooks in Cursor, in the order they are written. beforeSubmitPrompt opens a conversation's run before
// its first edit, since Cursor reports no session's start and the run's restore point takes its base at the run's
// first event: without it a conversation's first edit would be read into its base (MCP-M3-28's conformance replay);
// stop ends each turn, where the transcript is tailed.
var grokHookEvents = []harnessHookEvent{
	{name: "beforeSubmitPrompt"},
	{name: "beforeMCPExecution", permission: true},
	{name: "afterShellExecution"},
	{name: "afterMCPExecution"},
	{name: "afterFileEdit"},
	{name: "stop"},
}

// The hooks.json version ur writes and reads.
const grokHooksVersion = 1

func (self *grokInstallAdapter) directory(home string, projectDirectory string) string {
	if projectDirectory != "" {
		return filepath.Join(projectDirectory, ".cursor")
	}
	return filepath.Join(home, ".cursor")
}

func (self *grokInstallAdapter) files(home string, projectDirectory string) []*harnessFile {
	directory := self.directory(home, projectDirectory)
	mode := harnessFileMode(projectDirectory)
	return []*harnessFile{
		{path: filepath.Join(directory, "mcp.json"), mode: mode, kind: &harnessMcpEntryFile{}},
		{path: filepath.Join(directory, "hooks.json"), mode: mode, kind: &grokHooksFile{}},
	}
}

// Grok Build reads Agent Skills under .agents beside the .cursor configuration directory.
func (self *grokInstallAdapter) skillDirectory(home string, projectDirectory string) string {
	return harnessAgentsSkillDirectory(home, projectDirectory)
}

func (self *grokInstallAdapter) projectSettingsFiles(cwd string) []*harnessFile {
	return []*harnessFile{
		{path: filepath.Join(cwd, ".cursor", "hooks.json"), kind: &grokHooksFile{}},
	}
}

// DESIGN-COMPUTE §2.8's fills for grok, which the install's who-reads line names (§47.7, D-FL-4).
func (self *grokInstallAdapter) words() harnessWords {
	return harnessWords{harness: "Grok Build", vendor: "SpaceXSI", readers: "SpaceXSI, and for another company's model, that company"}
}

// Cursor's hooks.json.
type grokHooksFile struct{}

// One entry, as written. FailClosed is the fail-closed form's (harness_install.go).
type grokHookEntry struct {
	Command    string `json:"command"`
	Timeout    int    `json:"timeout,omitempty"`
	FailClosed bool   `json:"failClosed,omitempty"`
}

// The template's entry for event.
func (self *grokHooksFile) entry(event harnessHookEvent, template *harnessTemplate) *grokHookEntry {
	entry := &grokHookEntry{Command: template.hookCommand(), FailClosed: template.recordRequired}
	if event.permission {
		entry.Timeout = template.permissionTimeoutSeconds
	}
	return entry
}

// The template's hooks object.
func (self *grokHooksFile) hooks(template *harnessTemplate) map[string][]*grokHookEntry {
	hooks := map[string][]*grokHookEntry{}
	for _, event := range grokHookEvents {
		hooks[event.name] = []*grokHookEntry{self.entry(event, template)}
	}
	return hooks
}

// The event of a name, false for one ur does not hook.
func (self *grokHooksFile) event(name string) (harnessHookEvent, bool) {
	for _, event := range grokHookEvents {
		if event.name == name {
			return event, true
		}
	}
	return harnessHookEvent{}, false
}

// The sealed shape: {"version": 1, "hooks": {event: [entry, ...]}}.
func (self *grokHooksFile) template(template *harnessTemplate) (any, error) {
	hooks := map[string]any{}
	for _, event := range grokHookEvents {
		hooks[event.name] = []any{self.entry(event, template)}
	}
	return map[string]any{"version": grokHooksVersion, "hooks": hooks}, nil
}

// Whether an entry runs any ur's `ur hook`.
func grokUrishEntry(entry *harnessJsonNode) bool {
	command := entry.get("command")
	return command != nil && command.kind == harnessJsonString && harnessUrishCommand(command.text)
}

func (self *grokHooksFile) nextEdit(content []byte, template *harnessTemplate, maxDepth int) (*harnessEdit, error) {
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return harnessNewDocument(content, map[string]any{"version": grokHooksVersion, "hooks": self.hooks(template)})
	}
	if root.kind != harnessJsonObject {
		return nil, harnessConfigError("the document is no object")
	}
	version, err := root.member("version")
	if err != nil {
		return nil, err
	}
	if version == nil {
		return harnessJsonAddMember(content, root, "version", grokHooksVersion)
	}
	if same, err := harnessJsonSame(content, version.value, grokHooksVersion); err != nil || !same {
		return nil, harnessConfigError("a hooks.json version ur does not write")
	}
	hooks, err := root.member("hooks")
	if err != nil {
		return nil, err
	}
	if hooks == nil {
		return harnessJsonAddMember(content, root, "hooks", self.hooks(template))
	}
	if hooks.value.kind != harnessJsonObject {
		return nil, harnessConfigError("hooks is no object")
	}
	// ur's entries on an event ur does not hook
	for _, member := range hooks.value.members {
		if _, ours := self.event(member.key); ours || member.value.kind != harnessJsonArray {
			continue
		}
		for index, entry := range member.value.elements {
			if grokUrishEntry(entry) {
				return harnessJsonRemoveElement(content, member.value, index), nil
			}
		}
	}
	for _, event := range grokHookEvents {
		member, err := hooks.value.member(event.name)
		if err != nil {
			return nil, err
		}
		entry := self.entry(event, template)
		if member == nil {
			return harnessJsonAddMember(content, hooks.value, event.name, []*grokHookEntry{entry})
		}
		if member.value.kind != harnessJsonArray {
			return nil, harnessConfigError("hooks.%s is no list", event.name)
		}
		urEntries := []int{}
		for index, found := range member.value.elements {
			if grokUrishEntry(found) {
				urEntries = append(urEntries, index)
			}
		}
		if len(urEntries) == 0 {
			return harnessJsonAddElements(content, member.value, []any{entry})
		}
		if same, err := harnessJsonSame(content, member.value.elements[urEntries[0]], entry); err != nil || !same {
			if err != nil {
				return nil, err
			}
			return harnessJsonReplace(content, member.value.elements[urEntries[0]], entry)
		}
		if 1 < len(urEntries) {
			return harnessJsonRemoveElement(content, member.value, urEntries[1]), nil
		}
	}
	return nil, nil
}

func (self *grokHooksFile) extract(content []byte, template *harnessTemplate, maxDepth int) (any, error) {
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return nil, err
	}
	version, err := harnessJsonValue(content, root.get("version"))
	if err != nil {
		return nil, err
	}
	hooks := map[string]any{}
	if events := root.get("hooks"); events != nil && events.kind == harnessJsonObject {
		for _, member := range events.members {
			if member.value.kind != harnessJsonArray {
				continue
			}
			found := []any{}
			for _, entry := range member.value.elements {
				command := entry.get("command")
				if command == nil || command.kind != harnessJsonString || !template.ownsCommand(command.text) {
					continue
				}
				value, err := harnessJsonValue(content, entry)
				if err != nil {
					return nil, err
				}
				found = append(found, value)
			}
			if 0 < len(found) {
				sorted, err := harnessSortedByCanonical(found)
				if err != nil {
					return nil, err
				}
				hooks[member.key] = sorted
			}
		}
	}
	return map[string]any{"version": version, "hooks": hooks}, nil
}

// Every beforeMCPExecution entry that is not this ur's: Cursor's hooks name no matcher, so each one covers ur's tools.
func (self *grokHooksFile) competing(content []byte, template *harnessTemplate, maxDepth int) (int, error) {
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return 0, err
	}
	count := 0
	events := root.get("hooks")
	if events == nil || events.kind != harnessJsonObject {
		return 0, nil
	}
	for _, member := range events.members {
		if member.key != "beforeMCPExecution" || member.value.kind != harnessJsonArray {
			continue
		}
		for _, entry := range member.value.elements {
			command := entry.get("command")
			if command == nil || command.kind != harnessJsonString || !template.ownsCommand(command.text) {
				count += 1
			}
		}
	}
	return count, nil
}
