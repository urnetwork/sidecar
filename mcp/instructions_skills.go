//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

const (
	mcpPublishedSkillInstructions    = "The published integration skills are in urnetwork/skill."
	mcpCodexSkillHead                = "Read sidecar first. The release skill is present in the Codex user directory ~/.agents/skills/. "
	mcpCodexSkillPresentInstructions = mcpCodexSkillHead + mcpPublishedSkillInstructions
	mcpCodexInstallSkillInstructions = "Run ur install codex to add integration skills. " + mcpPublishedSkillInstructions
)

// Adds the installed-skill paragraph before the existing claims text, using the daemon's own installation scope.
func (self *McpServer) instructionsWithSkills(ctx context.Context, claims string) string {
	daemon, ok := self.daemon.(*daemonMcpDaemon)
	if !ok || ctx.Err() != nil {
		return claims
	}
	limits := self.settings.Mcp
	if limits.InstructionsHeadCharCount <= 0 || limits.InstructionsCharCount <= 0 {
		return claims
	}
	separator := ""
	if claims != "" {
		separator = "\n\n"
	}
	available := min(limits.InstructionsHeadCharCount, limits.InstructionsCharCount-utf8.RuneCountInString(claims)-len(separator))
	if available <= 0 {
		return claims
	}

	head := mcpCodexInstallSkillInstructions
	executableOf := self.settings.skillExecutable
	if executableOf == nil {
		executableOf = os.Executable
	}
	home, stateDirectory, instance := daemon.daemon.McpSkillScope()
	if executable, err := executableOf(); err == nil {
		head = mcpCodexUserSkillInstructions(ctx, home, stateDirectory, instance, executable, self.settings, available)
	}
	if len(head) > available {
		return claims
	}
	return head + separator + claims
}

// Selects instructions from this instance's Codex user configuration and adapter-owned release skill.
func mcpCodexUserSkillInstructions(ctx context.Context, home, stateDirectory, instance, executable string, settings *McpServerSettings, available int) string {
	ingest := settings.Ingest
	if ctx.Err() != nil || !filepath.IsAbs(home) || executable == "" || ingest == nil || ingest.HarnessConfigByteCount <= 0 {
		return mcpCodexInstallSkillInstructions
	}
	executable, err := filepath.Abs(executable)
	if err != nil {
		return mcpCodexInstallSkillInstructions
	}
	home = filepath.Clean(home)
	adapter, ok := harnessInstallAdapters[codexHookHarness]
	if !ok {
		return mcpCodexInstallSkillInstructions
	}
	for _, seal := range readHarnessSkillStatusSeals(ctx, stateDirectory, ingest.HarnessConfigByteCount) {
		if seal.Harness != codexHookHarness || seal.ProjectDirectory != "" || filepath.Clean(seal.Home) != home || filepath.Clean(seal.UrPath) != executable {
			continue
		}
		template := newHarnessTemplate(codexHookHarness, executable, seal.Agent, instance, seal.OutwardTools, ingest)
		if ctx.Err() != nil || seal.Instance != template.instance || seal.CloudKeyFile != "" || seal.TelemetryPort != 0 {
			return mcpCodexInstallSkillInstructions
		}
		template.recordRequired = seal.RecordRequired
		template.skillEnclave = seal.SkillEnclave
		template.supportSkill = seal.SupportSkill
		if seal.Gateway != nil && checkHarnessGateway(codexHookHarness, seal.Gateway) != nil {
			return mcpPublishedSkillInstructions
		}
		template.gateway = seal.Gateway.clone()

		root, err := openHarnessSkillStatusRoot(home)
		if err != nil {
			return mcpCodexInstallSkillInstructions
		}
		defer root.Close()
		location := adapter.skillDirectory(home, "")
		if !mcpCodexProtectedScopeMatches(root, home, location, adapter, seal, template, ingest) {
			return mcpCodexInstallSkillInstructions
		}
		if record := readHarnessSkillStatusRecord(stateDirectory, seal, ingest.HarnessConfigByteCount); record != nil {
			// The release core lists the areas in the recorded set. Reproduce that rendering for comparison.
			if record.Pending != nil || ctx.Err() != nil {
				return mcpCodexInstallSkillInstructions
			}
			status := inspectHarnessSkillDirectory(root, home, location, HarnessSkillStatus{}, seal, record, ingest.HarnessConfigByteCount)
			return mcpInstalledSkillInstructions(status, mcpSkillSet(settings), available)
		}
		// Before the skill record the installed core had no area list.
		core := &harnessSkillFile{skill: sidecar.SkillName}
		path := filepath.Join(location, harnessSkillsDirectoryName, core.skill, harnessSkillFileName)
		relative, err := filepath.Rel(home, path)
		if err != nil || !filepath.IsLocal(relative) {
			return mcpCodexInstallSkillInstructions
		}
		content, readable := harnessSkillStatusRead(root, relative, ingest.HarnessConfigByteCount)
		rendering, err := core.render(template)
		if readable && err == nil && bytes.Equal(content, rendering) {
			return mcpCodexSkillPresentInstructions
		}
		break
	}
	return mcpCodexInstallSkillInstructions
}

// Names only skills available through skill_read whose installed bytes match the release. Drop whole names
// from the end to leave the claims intact. The names and sentences are ASCII.
func mcpInstalledSkillInstructions(status HarnessSkillStatus, set []*sidecar.SidecarSkill, available int) string {
	present := func(name string) bool {
		return slices.Contains(status.Installed, name) && !slices.Contains(status.Changed, name)
	}
	if !present(sidecar.SkillName) {
		return mcpCodexInstallSkillInstructions
	}
	names := []string{}
	for _, skill := range set {
		if skill.Name != sidecar.SkillName && present(skill.Name) {
			names = append(names, skill.Name)
		}
	}
	for len(names) > 0 {
		head := mcpCodexSkillHead + "Installed area skills include " + strings.Join(names, ", ") + ". " + mcpPublishedSkillInstructions
		if len(head) <= available {
			return head
		}
		names = names[:len(names)-1]
	}
	return mcpCodexSkillPresentInstructions
}

// Matches the protected installation files with or without the historical block of skill hashes.
func mcpCodexProtectedScopeMatches(root *os.Root, home, skillDirectory string, adapter harnessInstallAdapter, seal *HarnessSeal, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) bool {
	stored := harnessSkillStatusLegacyHashes(seal)
	if stored == nil {
		return false
	}
	config := adapter.files(home, "")
	gateway := harnessGatewayFiles(adapter, home, template)
	protected := slices.Concat(config, gateway)
	layout := protected
	if len(seal.Files) != len(protected) {
		layout = slices.Concat(config, harnessSkillFiles(skillDirectory, "", template), gateway)
	}
	if !slices.EqualFunc(seal.Files, layout, func(entry *HarnessSealFile, file *harnessFile) bool {
		return entry.Path == file.path
	}) {
		return false
	}
	expected, err := harnessTemplateHashes(protected, template)
	if err != nil {
		return false
	}
	for i, file := range protected {
		if stored[file.path] != expected[i] {
			return false
		}
		relative, err := filepath.Rel(home, file.path)
		if err != nil || !filepath.IsLocal(relative) {
			return false
		}
		content, readable := harnessSkillStatusRead(root, relative, ingest.HarnessConfigByteCount)
		if !readable {
			return false
		}
		entries, err := file.kind.extract(content, template, ingest.HarnessConfigDepthCount)
		if err != nil {
			return false
		}
		actual, err := harnessEntriesSha256(entries)
		if err != nil || actual != expected[i] {
			return false
		}
		competing, err := file.kind.competing(content, template, ingest.HarnessConfigDepthCount)
		if err != nil || competing != 0 {
			return false
		}
	}
	return true
}
