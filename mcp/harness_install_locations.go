//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The installer and daemon share a layout, independent of the daemon's launch environment.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Explicit user configuration roots. The zero value preserves the historical layout and seals.
type HarnessInstallLocations struct {
	ConfigDirectory string `json:"config_directory,omitempty"`
	GrokDirectory   string `json:"grok_directory,omitempty"`
}

// Reject relative roots and locations a project or a private fixture cannot authorize.
func (self HarnessInstallLocations) check(harness, project string, scope *harnessInstallScope) error {
	if self == (HarnessInstallLocations{}) {
		return nil
	}
	if project != "" || scope != nil || self.GrokDirectory != "" && harness != grokHookHarness {
		return harnessConfigError("invalid configuration location for %s", harness)
	}
	for _, dir := range []string{self.ConfigDirectory, self.GrokDirectory} {
		if dir != "" && (!filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.ContainsAny(dir, "\n\r\x1b")) {
			return harnessConfigError("a harness configuration directory must be absolute")
		}
	}
	return nil
}

// Relocate only the user's own configuration. Project settings and the shared agents directory never move.
func (self HarnessInstallLocations) files(adapter harnessInstallAdapter, home, project string) []*harnessFile {
	files := adapter.files(home, project)
	if project != "" {
		return files
	}
	if self.ConfigDirectory != "" {
		for _, file := range files {
			name := filepath.Base(file.path)
			if _, ok := file.kind.(*copilotHooksFile); ok {
				name = filepath.Join("hooks", name)
			}
			file.path = filepath.Join(self.ConfigDirectory, name)
		}
	}
	if self.GrokDirectory != "" {
		files = append(files, &harnessFile{path: filepath.Join(self.GrokDirectory, "config.toml"), mode: 0o600, kind: &grokTuiConfigFile{}},
			&harnessFile{path: self.grokTuiHooksPath(), mode: 0o600, kind: &harnessGatewayOwnFile{render: func(template *harnessTemplate) ([]byte, error) {
				own := *template
				own.grokTui = true
				value, err := (&grokHooksFile{}).template(&own)
				if err != nil {
					return nil, err
				}
				data, err := json.MarshalIndent(value, "", "  ")
				return append(data, '\n'), err
			}}})
	}
	return files
}

// The hooks file of Grok Build's TUI, ur's whole.
func (self HarnessInstallLocations) grokTuiHooksPath() string {
	return filepath.Join(self.GrokDirectory, "hooks", "ur.json")
}

// Grok's server takes command and arguments alone. Never touch the user's other tables.
type grokTuiConfigFile struct{}

// The sealed server shape.
func (self *grokTuiConfigFile) template(template *harnessTemplate) (any, error) {
	return map[string]any{"command": template.urPath, "args": template.mcpArgs()}, nil
}

// Only the server's table is replaced on reinstall.
func (self *grokTuiConfigFile) nextEdit(content []byte, template *harnessTemplate, depth int) (*harnessEdit, error) {
	document, err := harnessParseToml(content, depth)
	if err != nil {
		return nil, err
	}
	tables, err := codexOwnedTables(document, codexServerKeys)
	if err != nil {
		return nil, err
	}
	value, _ := self.template(template)
	return codexTablesEdit(content, tables, codexServerKeys, self.ownTables(template), value)
}

// Codex's server table without the tools.
func (self *grokTuiConfigFile) ownTables(template *harnessTemplate) string {
	copyTemplate := *template
	copyTemplate.outwardTools = nil
	return (&codexConfigFile{}).block(&copyTemplate)
}

// Read the same server table as the installation.
func (self *grokTuiConfigFile) extract(content []byte, template *harnessTemplate, depth int) (any, error) {
	document, err := harnessParseToml(content, depth)
	if err != nil {
		return nil, err
	}
	tables, err := codexOwnedTables(document, codexServerKeys)
	if err != nil {
		return nil, err
	}
	return codexOwnedEntries(tables, codexServerKeys)
}

// The hook file owns the permission event.
func (self *grokTuiConfigFile) competing([]byte, *harnessTemplate, int) (int, error) { return 0, nil }

// A file symlink's final destination is fixed before approval, and checked again before publication.
func harnessInstallTarget(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", nil
	}
	return filepath.EvalSymlinks(path)
}

// A linked or relocated Codex configuration uses the ordinary exact-edit writer. The first-write
// journal only represents regular files rooted in the home.
func (self *HarnessInstallPlan) usesOwnership() bool {
	if self.scope != nil {
		return true
	}
	if self.args.ProjectDirectory != "" || self.args.Locations.ConfigDirectory != "" || !harnessRecordsOwnership(self.args.Harness, self.args.Home, self.args.StateDirectory) {
		return false
	}
	for _, file := range self.Files {
		if file.target != "" {
			return false
		}
	}
	return true
}

// Compact preview for a batch. The same token masking as the full diff applies.
func (self *HarnessInstallPlan) Preview(full bool) string {
	if full {
		return self.Diff()
	}
	view := *self
	view.Files = nil
	var own strings.Builder
	for _, file := range self.Files {
		if file.file != nil {
			switch file.file.kind.(type) {
			case *harnessSkillFile, *harnessGatewayOwnFile, *copilotHooksFile:
				state := "unchanged"
				switch {
				case file.Remove:
					state = "removed"
				case !file.Existed:
					state = "new"
				case file.Changed():
					state = "changed"
				}
				fmt.Fprintf(&own, "%s · %d bytes · %s\n", file.Path, len(file.After), state)
				continue
			}
		}
		view.Files = append(view.Files, file)
	}
	return view.Diff() + own.String()
}

// A previous successful write in this batch can have put the exact approved skill at a shared path.
// Only accept bytes and modes from a plan just written, leaving all other preview checks intact.
func (self *HarnessInstallPlan) ShareSkills(previous *HarnessInstallPlan) {
	if self.project != nil && previous.project != nil && os.SameFile(self.project.info, previous.project.info) {
		// Only adopt directories installed by our successful peer, with the same pinned identity.
		for path, dir := range self.project.directories {
			prior := previous.project.directories[path]
			if dir != nil || prior == nil {
				continue
			}
			root, err := self.project.root.OpenRoot(path)
			if err != nil {
				continue
			}
			info, err := root.Stat(".")
			if err != nil || !os.SameFile(info, prior.info) {
				root.Close()
				continue
			}
			self.project.directories[path] = &harnessProjectDirectory{root: root, entry: prior.entry, info: info}
		}
	}
	for _, file := range self.Files {
		if file.file == nil || file.Remove {
			continue
		}
		if _, skill := file.file.kind.(*harnessSkillFile); !skill {
			continue
		}
		for _, done := range previous.Files {
			if done.Path == file.Path && done.Changed() && !done.Remove && done.Mode == file.Mode && bytes.Equal(done.After, file.After) {
				file.Before = bytes.Clone(done.After)
				file.Existed = true
			}
		}
	}
}
