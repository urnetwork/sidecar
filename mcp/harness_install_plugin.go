//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// QD-1603 and QD-2148. Stage only private, unregistered files. A seal
// authorizes a later removal of exactly those files, never activation.
package mcp

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar/plugin"
)

const claudePluginPreview = ".ur-claude-plugin"

// Whole-file edits, with separate admission and first-write checks.
type claudePluginFile struct{ harnessGatewayOwnFile }

// Use the same command, agent label and instance as the ordinary entry.
func claudePluginFiles(home string) []*harnessFile {
	files := []*harnessFile{}
	for _, name := range plugin.ClaudeFiles() {
		render := func(template *harnessTemplate) ([]byte, error) {
			args := template.mcpArgs()
			if name == "monitor.json" {
				args = []string{"hook", "claude", "--wait"}
				if template.instance != "" {
					args = append(args, "--instance", template.instance)
				}
			}
			return plugin.ClaudeFile(name, template.urPath, args)
		}
		files = append(files, &harnessFile{path: filepath.Join(home, claudePluginPreview, filepath.FromSlash(name)), mode: 0o600, kind: &claudePluginFile{harnessGatewayOwnFile{render: render}}})
	}
	return files
}

// Never accept another install's bytes even when they match this release.
// A plain reinstall preserves a previously sealed preview unchanged.
func checkClaudePlugin(args *HarnessInstallArgs, template *harnessTemplate) error {
	if args.Harness != claudeHookHarness || args.ProjectDirectory != "" {
		if args.Plugin {
			return harnessConfigError("--plugin needs a Claude user install")
		}
		return nil
	}
	prior, err := readHarnessSeal(filepath.Join(args.StateDirectory, harnessSealDirectoryName, claudeHookHarness+".json"), args.Ingest.HarnessConfigByteCount)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	installed := prior != nil && prior.Plugin
	if !args.Plugin && !installed {
		return nil
	}
	if template.gateway != nil || args.Enclave || harnessScopeFor(args.Harness) != nil {
		return harnessConfigError("the private Claude plugin needs an ordinary user install")
	}
	if err := checkClaudePluginDirectory(args.Home); err != nil {
		return err
	}
	var edits *harnessInstallEdits
	if installed {
		if prior.Harness != args.Harness || prior.Home != args.Home || prior.ProjectDirectory != "" || prior.Instance != template.instance || prior.Gateway != nil {
			return harnessConfigError("the Claude plugin belongs to a different install")
		}
		if _, _, ok := harnessSealedConfigFiles(prior, harnessInstallAdapters[args.Harness]); !ok {
			return harnessConfigError("invalid Claude plugin seal")
		}
		edits, err = readHarnessInstallEdits(args, prior)
		if err != nil {
			return err
		}
		digest, err := harnessInstallSealDigest(prior)
		if err != nil || edits == nil || edits.Seal != digest {
			return harnessConfigError("missing Claude plugin ownership")
		}
	}
	for _, file := range claudePluginFiles(args.Home) {
		if err := harnessCheckSkillPath(file.path); err != nil {
			return err
		}
		before, mode, exists, err := harnessReadFile(file.path, args.Ingest)
		if err != nil {
			return err
		}
		if !installed && !exists {
			continue
		}
		if !installed || !exists || mode != file.mode {
			return harnessConfigError("unverified Claude plugin file %s", file.path)
		}
		entry, ok := edits.Config[file.path]
		if !ok || !entry.Created || entry.After != sha256.Sum256(before) {
			return harnessConfigError("unverified Claude plugin file %s", file.path)
		}
		current, err := file.kind.(*claudePluginFile).render(template)
		if err != nil {
			return err
		}
		if !bytes.Equal(before, current) {
			return harnessConfigError("uninstall the earlier Claude plugin before changing %s", file.path)
		}
	}
	template.plugin = true
	return nil
}

// Refuse a replacement between the approved preview and the atomic rename.
func (self *HarnessInstallPlan) checkPluginFile(file *HarnessFilePlan) error {
	if err := harnessCheckSkillPath(file.Path); err != nil {
		return err
	}
	before, mode, exists, err := harnessReadFile(file.Path, self.args.Ingest)
	if err != nil {
		return err
	}
	if exists != file.Existed || exists && (mode != file.Mode || !bytes.Equal(before, file.Before)) {
		return harnessConfigError("Claude plugin file changed after preview at %s", file.Path)
	}
	return nil
}

// Keep edited files by name. The journal must prove ownership of each
// exact byte before uninstall may remove an entire file.
func (self *HarnessRemoval) pluginFile(file *harnessFile) error {
	if err := harnessCheckSkillPath(file.path); err != nil {
		return err
	}
	entry, ok := self.edits.Config[file.path]
	if !ok || !entry.Created {
		return harnessConfigError("unverified Claude plugin file %s", file.path)
	}
	before, mode, exists, err := harnessReadFile(file.path, self.args.Ingest)
	if err != nil || !exists {
		return err
	}
	if mode != file.mode || entry.After != sha256.Sum256(before) {
		self.RetainedPluginFiles = append(self.RetainedPluginFiles, file.path)
		return nil
	}
	self.files.Files = append(self.files.Files, &HarnessFilePlan{Path: file.path, Before: before, Mode: mode, Existed: true, Remove: true, file: file})
	return nil
}

// An unregistered preview cannot share its private directory with
// unknown code. Do not enumerate through a link or descend beyond the
// manifest. Uninstall still removes only the individually proven files.
func checkClaudePluginDirectory(home string) error {
	root := filepath.Join(home, claudePluginPreview)
	files := claudePluginFiles(home)
	for _, dir := range []string{root, filepath.Join(root, ".claude-plugin")} {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return harnessConfigError("unverified Claude plugin directory %s", dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			if dir == root && entry.Name() == ".claude-plugin" {
				continue
			}
			if !slices.ContainsFunc(files, func(file *harnessFile) bool { return path == file.path }) {
				return harnessConfigError("unverified Claude plugin file %s", path)
			}
		}
	}
	return nil
}
