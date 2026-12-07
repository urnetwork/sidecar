//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

const (
	mcpCodexSkillPresentInstructions = "Read sidecar first. The release skill is present in the Codex user directory ~/.agents/skills/. The published integration skills are in urnetwork/skill."
	mcpCodexInstallSkillInstructions = "Run ur install-harness codex to add integration skills. The published integration skills are in urnetwork/skill."
)

// Adds the fixed installed-skill paragraph before the existing claims text, using the daemon's own installation scope.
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
	if executable, err := executableOf(); err == nil && mcpCodexCoreSkillPresent(ctx, home, stateDirectory, instance, executable, self.settings.Ingest) {
		head = mcpCodexSkillPresentInstructions
	}
	if len(head) > available {
		return claims
	}
	return head + separator + claims
}

// Checks this instance's Codex user configuration and observes the release skill at its adapter-owned location.
func mcpCodexCoreSkillPresent(ctx context.Context, home, stateDirectory, instance, executable string, ingest *sidecar.SidecarIngestSettings) bool {
	if ctx.Err() != nil || !filepath.IsAbs(home) || executable == "" || ingest == nil || ingest.HarnessConfigByteCount <= 0 {
		return false
	}
	executable, err := filepath.Abs(executable)
	if err != nil {
		return false
	}
	home = filepath.Clean(home)
	adapter, ok := harnessInstallAdapters[codexHookHarness]
	if !ok {
		return false
	}
	for _, seal := range readHarnessSkillStatusSeals(ctx, stateDirectory, ingest.HarnessConfigByteCount) {
		if seal.Harness != codexHookHarness || seal.ProjectDirectory != "" || filepath.Clean(seal.Home) != home || filepath.Clean(seal.UrPath) != executable {
			continue
		}
		template := newHarnessTemplate(codexHookHarness, executable, seal.Agent, instance, seal.OutwardTools, ingest)
		if ctx.Err() != nil || seal.Instance != template.instance || seal.CloudKeyFile != "" || seal.TelemetryPort != 0 {
			return false
		}
		template.recordRequired = seal.RecordRequired
		template.skillEnclave = seal.SkillEnclave
		template.supportSkill = seal.SupportSkill
		if seal.Gateway != nil && checkHarnessGateway(codexHookHarness, seal.Gateway) != nil {
			return false
		}
		template.gateway = seal.Gateway.clone()

		root, err := openHarnessSkillStatusRoot(home)
		if err != nil {
			return false
		}
		defer root.Close()
		location := adapter.skillDirectory(home, "")
		if !mcpCodexProtectedScopeMatches(root, home, location, adapter, seal, template, ingest) {
			return false
		}
		core := &harnessSkillFile{skill: sidecar.SkillName}
		path := filepath.Join(location, harnessSkillsDirectoryName, core.skill, harnessSkillFileName)
		relative, err := filepath.Rel(home, path)
		if err != nil || !filepath.IsLocal(relative) {
			return false
		}
		content, readable := harnessSkillStatusRead(root, relative, ingest.HarnessConfigByteCount)
		rendering, err := core.render(template)
		return readable && err == nil && bytes.Equal(content, rendering)
	}
	return false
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
