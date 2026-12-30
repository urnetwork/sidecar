//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Remove one install from a confirmed set. Select paths from the local adapter, replay the
// sealed writer, and compare the preview a second time before changing any file.
package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// One removal. The transactional user install keeps its original journal and recovery path.
type HarnessRemoval struct {
	RetainedPluginFiles          []string
	RetainedSkills, SharedSkills []string
	Gateway                      *HarnessGateway
	GatewayRemoved               bool
	MissingProject               bool
	args                         HarnessUninstallArgs
	seal                         *HarnessSeal
	owned                        *HarnessUninstallPlan
	gateway                      *HarnessGatewayUninstallPlan
	files                        *HarnessInstallPlan
	edits                        *harnessInstallEdits
	inventory                    []byte
	// The skills no other install shares, whose folders go once they are empty, and those empty before the removal.
	skillFiles, emptySkills []*harnessFile
}

// Release pinned project directories after the preview, including on cancellation.
func (self *HarnessRemoval) Close() {
	if self.files != nil {
		self.files.Close()
	}
}

// An install whose seal has no ownership record of its own, so nothing tells ur's writes from the person's. One such
// seal refuses the whole uninstall it is part of (QD-1810).
var ErrHarnessUnowned = errors.New("harness install has no first-write ownership record")

// The refusal names the seal's file, which is what the person looks for, and why its record does not serve.
func harnessUnownedError(seal *HarnessSeal, state string, reason string) error {
	return fmt.Errorf("%w: %w: %s: %s", ErrHarnessConfig, ErrHarnessUnowned, seal.path(state), reason)
}

// The source of the executable and template is the checked seal, even after ur has moved.
// Earlier selections in this scope are expected to have finished when the plan is written.
func PlanHarnessRemoval(args *HarnessUninstallArgs, project string, earlier []string) (*HarnessRemoval, error) {
	adapter, known := harnessInstallAdapters[args.Harness]
	if !known {
		return nil, fmt.Errorf("%w: %q", ErrHarnessUnknown, args.Harness)
	}
	if args.Ingest == nil || !filepath.IsAbs(args.Home) || !filepath.IsAbs(args.StateDirectory) || !filepath.IsAbs(args.UrPath) || project != "" && (!filepath.IsAbs(project) || project != filepath.Clean(project)) {
		return nil, harnessConfigError("invalid harness uninstall scope")
	}
	if bound := harnessScopeFor(args.Harness); bound != nil {
		if project != "" || !bound.matches(args.Home, args.StateDirectory) {
			return nil, harnessConfigError("invalid harness uninstall scope")
		}
		plan, err := PlanHarnessUninstall(args)
		if plan == nil || err != nil {
			return nil, err
		}
		return &HarnessRemoval{owned: plan, RetainedSkills: plan.RetainedSkills, SharedSkills: plan.SharedSkills}, nil
	}
	scope := *args
	if scope.Instance == "" {
		scope.Instance = sidecar.DefaultSidecarSettings().Instance
	}
	instance := scope.Instance
	if instance == sidecar.DefaultSidecarSettings().Instance {
		instance = ""
	}
	path := (&HarnessSeal{Harness: scope.Harness, ProjectDirectory: project}).path(scope.StateDirectory)
	if err := harnessCheckSkillPath(path); err != nil {
		return nil, err
	}
	seal, err := readHarnessSeal(path, scope.Ingest.HarnessConfigByteCount)
	if errors.Is(err, os.ErrNotExist) {
		if project == "" && harnessRecordsOwnership(scope.Harness, scope.Home, scope.StateDirectory) {
			plan, err := PlanHarnessUninstall(&scope)
			if plan == nil || err != nil {
				return nil, err
			}
			return &HarnessRemoval{owned: plan, RetainedSkills: plan.RetainedSkills, SharedSkills: plan.SharedSkills}, nil
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if seal.Instance != instance {
		return nil, harnessConfigError("harness install seal names another instance")
	}
	if seal.Harness != scope.Harness || seal.ProjectDirectory != project || project == "" && seal.Home != scope.Home || project != "" && (seal.Home != "" || seal.Gateway != nil) || !filepath.IsAbs(seal.UrPath) {
		return nil, harnessConfigError("harness install seal names another scope or executable")
	}
	if _, _, ok := harnessSealedConfigFiles(seal, adapter); !ok {
		return nil, harnessConfigError("invalid harness seal for %s", scope.Harness)
	}
	scope.UrPath = seal.UrPath
	plan := &HarnessRemoval{args: scope, seal: seal}
	if err := plan.prepare(adapter, earlier); err != nil {
		plan.Close()
		return nil, err
	}
	return plan, nil
}

// Restore the gateway before replaying the plain insertions, without writing at preview time.
func (self *HarnessRemoval) prepare(adapter harnessInstallAdapter, earlier []string) error {
	args, seal := &self.args, self.seal
	var err error
	if seal.Gateway != nil {
		hashes := NewHarnessConfigHashes(&HarnessConfigHashesArgs{StateDirectory: args.StateDirectory, Ingest: args.Ingest})
		if changed, err := hashes.checkSeal(seal, adapter); err != nil || changed {
			return harnessConfigError("gateway settings changed since installation, review them with ur doctor")
		}
		self.gateway, err = PlanHarnessGatewayUninstall(&HarnessGatewayUninstallArgs{Harness: args.Harness, Home: args.Home, UrPath: args.UrPath, Instance: args.Instance, StateDirectory: args.StateDirectory, Ingest: args.Ingest})
		if err != nil {
			return err
		}
		self.Gateway = seal.Gateway.clone()
		seal = self.gateway.Seal
	}
	install := &HarnessInstallArgs{Harness: seal.Harness, Home: args.Home, StateDirectory: args.StateDirectory, ProjectDirectory: seal.ProjectDirectory, UrPath: seal.UrPath, Instance: args.Instance, Ingest: args.Ingest, Locations: seal.Locations}
	self.edits, err = readHarnessInstallEdits(install, seal)
	if err != nil {
		return err
	}
	if seal.ProjectDirectory == "" && harnessRecordsOwnership(args.Harness, args.Home, args.StateDirectory) && self.edits == nil {
		if self.gateway == nil {
			self.owned, err = PlanHarnessUninstall(args)
		} else {
			state, openErr := openHarnessSkillStatusRoot(args.StateDirectory)
			if openErr != nil {
				return openErr
			}
			defer state.Close()
			self.owned, err = previewOwnedUninstall(args, state, self.gateway)
		}
		if err != nil {
			return err
		}
		if self.owned == nil {
			return harnessConfigError("the install changed since the preview")
		}
		self.RetainedSkills, self.SharedSkills = self.owned.RetainedSkills, self.owned.SharedSkills
		return nil
	}
	self.files = &HarnessInstallPlan{args: install, Seal: seal}
	if project := seal.ProjectDirectory; project != "" {
		if _, err := os.Lstat(project); errors.Is(err, os.ErrNotExist) {
			self.MissingProject = true
			return nil
		}
		self.files.project, err = openHarnessInstallProject(project)
		if err != nil {
			return err
		}
	}
	digest, err := harnessInstallSealDigest(seal)
	if err != nil {
		return err
	}
	if self.edits == nil {
		return harnessUnownedError(self.seal, args.StateDirectory, "the record is missing")
	}
	if self.edits.Seal != digest {
		return harnessUnownedError(self.seal, args.StateDirectory, "the record describes another install")
	}
	hashes := NewHarnessConfigHashes(&HarnessConfigHashesArgs{StateDirectory: args.StateDirectory, Ingest: args.Ingest})
	self.files.template, err = hashes.templateOf(seal)
	if err != nil {
		return err
	}
	for _, file := range seal.Locations.files(adapter, seal.Home, seal.ProjectDirectory) {
		if err := self.config(file); err != nil {
			return fmt.Errorf("%s: %w", file.path, err)
		}
	}
	if seal.Plugin {
		for _, file := range claudePluginFiles(seal.Home) {
			if err := self.pluginFile(file); err != nil {
				return err
			}
		}
	}
	return self.skills(adapter, earlier)
}

// Locate the exact confirmed insertion in a shared settings file, retaining the surrounding bytes.
func (self *HarnessRemoval) config(file *harnessFile) error {
	owner, ok := self.edits.Config[file.path]
	if !ok {
		// an install that replaced a value of the person's records nothing of that file, since undoing it would lose theirs
		return harnessUnownedError(self.seal, self.args.StateDirectory, "the install replaced an entry of yours in this file")
	}
	if len(owner.Edits) == 0 {
		return nil
	}
	read := harnessReadFile
	if self.files.project != nil {
		read = self.files.project.readFile
	}
	before, mode, exists, err := read(file.path, self.args.Ingest)
	if err != nil || !exists {
		return err
	}
	target, err := harnessInstallTarget(file.path)
	if err != nil {
		return err
	}
	if self.gateway != nil {
		for _, restore := range self.gateway.Files {
			if restore.Path == file.path {
				if target != "" {
					return harnessConfigError("cannot restore a gateway through a link")
				}
				before = restore.After
			}
		}
	}
	after, err := owner.undo(file, before, self.files.template, self.args.Ingest)
	if err != nil || bytes.Equal(before, after) {
		return err
	}
	remove := owner.Created && len(after) == 0
	if remove && target != "" {
		return harnessConfigError("a link replaced the installed file")
	}
	self.files.Files = append(self.files.Files, &HarnessFilePlan{Path: file.path, Before: before, After: after, Mode: mode, Existed: true, Remove: remove, file: file, target: target})
	return nil
}

// A skill belongs to the last installer using it. Resolve any aliases of the same shared
// directory and compute the final claim again once the earlier plans have actually completed.
func (self *HarnessRemoval) skills(adapter harnessInstallAdapter, earlier []string) error {
	plan := self.files
	inventory, raw, err := readHarnessSkillRecord(plan.args, plan.Seal)
	if err != nil {
		return err
	}
	if inventory != nil && inventory.Pending != nil {
		return harnessConfigError("finish the pending skill install first")
	}
	self.inventory = raw
	others, bad, err := ReadHarnessSeals(self.args.StateDirectory, self.args.Ingest.HarnessConfigByteCount)
	if err != nil || bad != 0 {
		return harnessConfigError("cannot check other skill installs")
	}
	for index, dir := range plan.Seal.Locations.skillDirectories(adapter, plan.Seal.Home, plan.Seal.ProjectDirectory) {
		var shared bool
		for _, peer := range others {
			if peer.ProjectDirectory == plan.Seal.ProjectDirectory && (peer.Harness == plan.Seal.Harness || slices.Contains(earlier, peer.Harness)) {
				continue
			}
			adapter, known := harnessInstallAdapters[peer.Harness]
			if !known {
				return harnessConfigError("unknown harness in installed state")
			}
			for _, root := range peer.Locations.skillDirectories(adapter, peer.Home, peer.ProjectDirectory) {
				if harnessSameSkillDirectory(root, dir) {
					shared = true
				}
			}
		}
		for _, file := range harnessUninstallSkillFiles(dir) {
			if !shared {
				self.skillFiles = append(self.skillFiles, file)
			}
			digest := self.edits.Skills[file.path]
			if index == 0 && inventory != nil {
				if entry, ok := inventory.find(file.kind.(*harnessSkillFile).skill); ok {
					digest = entry.WrittenSha256
				}
			}
			if digest == "" {
				continue
			}
			before, mode, exists, err := plan.readSkillFile(file.path)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			if harnessWrittenSkill(before) != digest {
				self.RetainedSkills = append(self.RetainedSkills, file.path)
				continue
			}
			if shared {
				self.SharedSkills = append(self.SharedSkills, file.path)
				continue
			}
			plan.Files = append(plan.Files, &HarnessFilePlan{Path: file.path, Existed: true, Before: before, Mode: mode, Remove: true, file: file})
		}
	}
	self.emptySkills, err = self.emptySkillDirectories(self.skillFiles)
	return err
}

// Show the gateway restoration before the plain edits, redacting exporter tokens from both.
func (self *HarnessRemoval) Diff() string {
	var diff strings.Builder
	if self.gateway != nil {
		diff.WriteString(self.gateway.Diff())
	}
	if self.owned != nil {
		diff.WriteString(self.owned.Diff())
	}
	if self.files != nil && !self.MissingProject {
		diff.WriteString(self.files.Diff())
	}
	for _, file := range self.emptySkills {
		fmt.Fprintf(&diff, "remove empty skill directory %q\n", filepath.Dir(file.path))
	}
	return diff.String()
}

// Compare the seal, private record, link targets and exact before and after bytes. The preview
// itself is retained through approval so a replaced project directory cannot redirect an edit.
func (self *HarnessRemoval) check() error {
	if self.files != nil && self.files.project != nil {
		if err := self.files.project.check(); err != nil {
			return err
		}
	}
	now, err := PlanHarnessRemoval(&self.args, self.seal.ProjectDirectory, nil)
	if err != nil {
		return err
	}
	if now == nil {
		return harnessConfigError("the install disappeared after the preview")
	}
	defer now.Close()
	changed := harnessConfigError("the harness files changed since the uninstall preview")
	if !self.seal.equal(now.seal) || self.MissingProject != now.MissingProject || !reflect.DeepEqual(self.edits, now.edits) || !bytes.Equal(self.inventory, now.inventory) || self.Diff() != now.Diff() {
		return changed
	}
	if self.files != nil {
		if now.files == nil || len(self.files.Files) != len(now.files.Files) {
			return changed
		}
		for i, file := range self.files.Files {
			other := now.files.Files[i]
			if file.target != other.target || file.Mode != other.Mode || file.Path != other.Path || !bytes.Equal(file.Before, other.Before) || !bytes.Equal(file.After, other.After) {
				return changed
			}
		}
	}
	return nil
}

// Commit the gateway first, then the exact approved plain edits, then retire metadata.
// A retry can skip files already at their original contents.
func (self *HarnessRemoval) Write() error {
	if self.owned != nil && self.gateway == nil {
		return self.owned.Write()
	}
	if self.files != nil && self.inventory != nil {
		self.files.skillRecord = &harnessSkillRecordPlan{path: harnessSkillRecordPath(self.seal, self.args.StateDirectory)}
		lock, err := self.files.lockSkillInstall()
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	if err := self.check(); err != nil {
		return err
	}
	if self.gateway != nil {
		if err := self.gateway.Write(); err != nil {
			return err
		}
		self.GatewayRemoved = true
	}
	if self.owned != nil {
		return self.owned.Write()
	}
	for _, file := range self.files.Files {
		if err := self.apply(file); err != nil {
			return fmt.Errorf("%s: %w", file.Path, err)
		}
	}
	// before the record goes, which alone proves the folders
	if err := self.removeSkillDirectories(); err != nil {
		return err
	}
	state := self.args.StateDirectory
	for _, path := range []string{harnessSkillRecordPath(self.seal, state), self.seal.path(state), harnessInstallEditsPath(self.seal, state)} {
		if err := harnessCheckSkillPath(path); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Pin the project and keep existing permissions. Recheck both the destination and the
// approved bytes immediately before each replacement.
func (self *HarnessRemoval) apply(file *HarnessFilePlan) error {
	project := self.files.project
	read := harnessReadFile
	if project != nil {
		read = project.readFile
	}
	check := func() error {
		if _, ok := file.file.kind.(*claudePluginFile); ok {
			if err := harnessCheckSkillPath(file.Path); err != nil {
				return err
			}
		}
		target, err := harnessInstallTarget(file.Path)
		if err != nil || target != file.target {
			return harnessConfigError("the destination changed after the preview")
		}
		now, mode, exists, err := read(file.Path, self.args.Ingest)
		if err != nil || !exists || mode != file.Mode || !bytes.Equal(now, file.Before) {
			return harnessConfigError("the file changed after the preview")
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	if file.Remove {
		if _, skill := file.file.kind.(*harnessSkillFile); skill {
			return self.files.removeSkillFile(file.Path)
		}
		if project != nil {
			path, err := project.relative(file.Path)
			if err != nil {
				return err
			}
			if err := project.check(); err != nil {
				return err
			}
			return project.root.Remove(path)
		}
		return os.Remove(file.Path)
	}
	if project != nil {
		return project.writeFile(file.Path, file.After, file.Mode, false)
	}
	path := file.Path
	if file.target != "" {
		path = file.target
	}
	return harnessWriteFileIn(nil, path, file.After, file.Mode, true, check)
}
