//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Antigravity's install (§16.7's table; owner decision 819; D-SKILL-16; the lane's reading of the design's names,
// QD-1592 and QD-1789), dark until a live conformance run passes (QD-1589): Ingest.InstallHarnesses does not hold agy,
// so PlanHarnessInstall refuses it as not in this release, and a run with a release list that holds it (the live
// conformance run's) writes into ~/.gemini/config, which Antigravity's CLI, App and IDE share:
//
//	MCP entry  mcpServers.ur in ~/.gemini/config/mcp_config.json, as `agy mcp add` writes it from CLI 1.1.16:
//	           {"command": <ur>, "args": ["mcp", ...]}, no transport named (the reading)
//	ask        no rule in a file: Antigravity's MCP tools ask by default, and PreToolUse answers force_ask for ur's
//	           outward tools, from the catalog built into the ur binary (AgyHookAnswer), so the hook entry is the ask
//	hooks      ~/.gemini/config/hooks.json, in Claude Code's settings shape (the reading): SessionStart,
//	           PreInvocation, PreToolUse, PostToolUse, PostInvocation and Stop, each one group with no matcher, so it
//	           covers every tool, holding one {"type": "command", "command": <ur> hook agy} entry: command hooks only.
//	           No timeout is written, so Antigravity's 30 s default holds, which ur hook keeps well under: it exits
//	           within Ingest.HookExitTimeout, Ingest.HookTaskTimeout at a Stop a task waits for, or Ingest.HookPathTimeout
//	           for a PreToolUse naming paths, which no Antigravity call does, and no Antigravity hook waits on a
//	           presence prompt
//	fail-closed Antigravity documents no fail-closed setting, so under record_required --required's exit 2 is the
//	           form, blocking a PreToolUse only while the hook runs, as Codex's (§16.7); `ur status` says so
//	skills     the plain skill files under ~/.agents/skills, which Antigravity's CLI and App read, and the same files
//	           under ~/.gemini/config/skills, for its IDE, which may not read ~/.agents (D-SKILL-16; Q-SKILL-8;
//	           harness_install_skill.go); `ur status` describes each copy on its own line, naming its directory
//	           (InspectHarnessSkills)
//	--project  refused, naming the user form, until §16.7 names Antigravity's project files (QD-1594)
//	exporter   none: §16.7 names no exporter of Antigravity's, so no telemetry pair is drawn for it and its model
//	           calls are not recorded (harness_telemetry.go)
//	sidecar    the App's sidecar entry, DESIGN-COMPUTE §7.12's background process for runs, is CO-52's, not this
//	           install's
//
// What the seal hashes, one entries hash a file, in this order: mcpServers.ur as mcp_config.json holds it, and per
// event each of this ur's hook entries in hooks.json with its group's matcher, sorted by their canonical bytes (§16.7's
// config hash). The skill files are plain, outside the seal (QD-1643). Another's PreToolUse hook whose matcher covers
// ur's tools, in hooks.json or in a session's project's .gemini/config/hooks.json (a reading: the user file's path
// under the project, as Codex's project files are read), can answer before ur's does, so it counts as competing. An
// edit anywhere else in either file changes nothing, and Gemini CLI's ~/.gemini/settings.json is never read or
// written: `ur install gemini` writes that file, and each install keeps to its own.

package mcp

import (
	"fmt"
	"path/filepath"
)

// Antigravity's install.
type agyInstallAdapter struct{}

// The events ur hooks in Antigravity, in the order they are written, none with a matcher.
var agyHookEvents = []harnessHookEvent{
	{name: "SessionStart", start: true},
	{name: "PreInvocation"},
	{name: agyAnsweringEvent},
	{name: "PostToolUse"},
	{name: "PostInvocation"},
	{name: "Stop"},
}

// The directory under home that Antigravity's CLI, App and IDE share.
func agyConfigDirectory(home string) string {
	return filepath.Join(home, ".gemini", "config")
}

// mcp_config.json and hooks.json under ~/.gemini/config, in that order.
func (self *agyInstallAdapter) files(home string, projectDirectory string) []*harnessFile {
	directory := agyConfigDirectory(home)
	mode := harnessFileMode("")
	return []*harnessFile{
		{path: filepath.Join(directory, "mcp_config.json"), mode: mode, kind: &harnessMcpEntryFile{}},
		{path: filepath.Join(directory, "hooks.json"), mode: mode, kind: &harnessHooksFile{events: agyHookEvents}},
	}
}

// Antigravity's CLI and App read Agent Skills under ~/.agents/skills.
func (self *agyInstallAdapter) skillDirectory(home string, projectDirectory string) string {
	return harnessAgentsSkillDirectory(home, projectDirectory)
}

// Its IDE may not read ~/.agents/skills, so a user install's files go under ~/.gemini/config/skills too (D-SKILL-16).
// D-SKILL-16 names that copy for the person's own files alone, so a project has none; its install is refused besides
// (projectRefusal).
func (self *agyInstallAdapter) mirrorSkillDirectories(home string, projectDirectory string) []string {
	if projectDirectory != "" {
		return nil
	}
	return []string{agyConfigDirectory(home)}
}

// A session's project's hooks.json, where another's PreToolUse hook counts as competing at SessionStart.
func (self *agyInstallAdapter) projectSettingsFiles(cwd string) []*harnessFile {
	return []*harnessFile{
		{path: filepath.Join(agyConfigDirectory(cwd), "hooks.json"), kind: &harnessHooksFile{events: agyHookEvents}},
	}
}

// DESIGN-COMPUTE §2.8's fills for agy, which the install's who-reads line names (§47.7, D-FL-4).
func (self *agyInstallAdapter) words() harnessWords {
	return harnessWords{harness: "Antigravity", vendor: "Google", readers: "Google, and for another company's model, that company"}
}

// --project is refused until §16.7 names Antigravity's project files (QD-1594).
func (self *agyInstallAdapter) projectRefusal() error {
	return fmt.Errorf("%w: Antigravity takes a user install only, `ur install agy` without --project: §16.7 names no "+
		"project files of Antigravity's yet", ErrHarnessProjectUnsupported)
}

var (
	_ harnessInstallAdapter = (*agyInstallAdapter)(nil)
	_ harnessProjectRefuser = (*agyInstallAdapter)(nil)
	_ harnessSkillMirror    = (*agyInstallAdapter)(nil)
)
