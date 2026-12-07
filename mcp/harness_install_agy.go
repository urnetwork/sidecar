//go:build !js && !ios && !android && !sdk_mobile_bind

// Antigravity's user install projection (DESIGN §16.7, QD-1594). The design fixture can plan the
// MCP entry and both plain skill copies. hooks.json has a path and named command hooks, with its wire format
// pending conformance (QD-1592). The projection has no write or seal operation.

package mcp

import (
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
)

const agyHookDefaultTimeout = 30 * time.Second

// The known user files, and the facts the design supplies about the unfinished hook file.
type agyInstallProjection struct {
	mcpEntry           *HarnessFilePlan
	skills             []*HarnessFilePlan
	hooksPath          string
	hookCommand        string
	hookEvents         []string
	hookDefaultTimeout time.Duration
}

// The install is gated before it can resolve or open any files. The design gives only the user form.
func agyInstallRefusal(project bool) error {
	if project {
		return fmt.Errorf("%s --project is unavailable. The user %w", agyHookHarness, ErrHarnessUnreleased)
	}
	return fmt.Errorf("%s %w", agyHookHarness, ErrHarnessUnreleased)
}

// Plans the locally specified edits under a supplied home using the existing exact-edit and skill rendering code.
func projectAgyInstall(home string, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) (*agyInstallProjection, error) {
	if !filepath.IsAbs(home) || !filepath.IsAbs(template.urPath) {
		return nil, harnessConfigError("the home directory and ur's path must be absolute")
	}
	configDirectory := filepath.Join(home, ".gemini", "config")
	mcpFile := &harnessFile{
		path: filepath.Join(configDirectory, "mcp_config.json"),
		mode: harnessFileMode(""),
		kind: &harnessMcpEntryFile{},
	}
	mcpEntry, err := planHarnessFile(mcpFile, template, ingest)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", mcpFile.path, err)
	}
	projection := &agyInstallProjection{
		mcpEntry:           mcpEntry,
		hooksPath:          filepath.Join(configDirectory, "hooks.json"),
		hookCommand:        template.hookCommand(),
		hookEvents:         slices.Clone(agyHookEvents),
		hookDefaultTimeout: agyHookDefaultTimeout,
	}
	skillFiles := harnessSkillFiles(harnessAgentsSkillDirectory(home, ""), "", template)
	skillFiles = append(skillFiles, harnessSkillFiles(configDirectory, "", template)...)
	for _, file := range skillFiles {
		plan, err := planHarnessFile(file, template, ingest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		projection.skills = append(projection.skills, plan)
	}
	return projection, nil
}
