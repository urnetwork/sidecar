//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

// A plain skill may still be needed by another install of this instance. Use earlier seals' explicit
// paths as well as the installed profile of a registered adapter. A seal is only a reason to keep a
// path here. Only compare metadata of validated scopes and named skills. Never open peer file contents.
func ownedSharedSkills(state *os.Root, args *HarnessUninstallArgs) (map[string]bool, error) {
	entries, err := fs.ReadDir(state.FS(), harnessSealDirectoryName)
	if err != nil {
		return nil, err
	}
	bound := harnessScopeFor(args.Harness)
	stat := os.Stat
	if bound != nil {
		home, err := bound.open(args.Home)
		if err != nil {
			return nil, err
		}
		defer home.Close()
		stat = func(path string) (os.FileInfo, error) {
			relative, err := harnessRelativePath(args.Home, path)
			if err != nil {
				return nil, err
			}
			return home.Stat(relative)
		}
	}
	found := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") || name == harnessTelemetryFileName || name == args.Harness+".json" {
			continue
		}
		seal := &HarnessSeal{}
		if err := readOwnedInstallMetadata(state, name, args.Ingest, seal); err != nil {
			return nil, harnessConfigError("cannot check shared harness skills against %s", name)
		}
		if seal.Version != harnessSealVersion || seal.Harness == "" || name != filepath.Base(seal.path(args.StateDirectory)) {
			return nil, harnessConfigError("invalid harness seal %s while checking shared harness skills", name)
		}
		instance := seal.Instance
		if instance == "" {
			instance = sidecar.DefaultSidecarSettings().Instance
		}
		if instance != args.Instance {
			continue
		}
		scope := seal.Home
		if seal.ProjectDirectory != "" {
			scope = seal.ProjectDirectory
		}
		if !filepath.IsAbs(scope) || filepath.Clean(scope) != scope || seal.ProjectDirectory != "" && seal.Home != "" {
			return nil, harnessConfigError("invalid harness scope in %s", name)
		}
		if bound != nil && (scope != bound.home || seal.ProjectDirectory != "" || seal.Harness != pairedOwnershipHarness && seal.Harness != codexHookHarness) {
			return nil, harnessConfigError("cannot establish a shared skill outside this scope")
		}
		adapter, known := harnessInstallAdapters[seal.Harness]
		var claims []string
		if known {
			files, _, valid := harnessSealedConfigFiles(seal, adapter)
			if !valid {
				return nil, harnessConfigError("invalid harness seal %s while checking overlapping files", name)
			}
			for _, file := range files {
				claims = append(claims, file.path)
			}
			directory := adapter.skillDirectory(seal.Home, seal.ProjectDirectory)
			peer := harnessSkillFiles(directory, seal.ProjectDirectory, &harnessTemplate{supportSkill: seal.SupportSkill})
			if bound == nil {
				// Status seals no longer enumerate ordinary skills. The peer record can retain
				// more names, but can never supply an arbitrary path or authorize a removal.
				inventory, _, err := readHarnessSkillRecord(&HarnessInstallArgs{StateDirectory: args.StateDirectory, Ingest: args.Ingest}, seal)
				if err != nil || inventory != nil && inventory.Pending != nil {
					return nil, harnessConfigError("cannot establish skill ownership for %s", name)
				}
				for _, f := range harnessUninstallSkillFiles(directory) {
					if inventory == nil {
						// Earlier seals do not prove that an additional file is unused.
						claims = append(claims, f.path)
					} else if _, ok := inventory.find(f.kind.(*harnessSkillFile).skill); ok {
						claims = append(claims, f.path)
					}
				}
				if inventory != nil {
					peer = nil
				}
			}
			for _, file := range peer {
				claims = append(claims, file.path)
			}
		}
		if seal.Harness == args.Harness && seal.ProjectDirectory != "" {
			// The project seal filename hashes the spelling of the directory. A second spelling
			// of the same directory has a different seal name but still owns the same files.
			project, err := os.Stat(scope)
			if err != nil || !project.IsDir() {
				return nil, harnessConfigError("cannot establish harness project identity for %s", name)
			}
			home, err := os.Stat(filepath.Clean(args.Home))
			if err != nil || !home.IsDir() || os.SameFile(home, project) {
				return nil, harnessConfigError("harness config may also be used by project install %s", name)
			}
		}
		// Historical Agent Skills entries are also direct references. An unknown adapter cannot
		// supply arbitrary paths for metadata lookups or establish a new removal authority.
		if !known {
			skills := harnessUninstallSkillFiles(harnessAgentsSkillDirectory(scope, ""))
			for _, file := range seal.Files {
				if file == nil || !filepath.IsAbs(file.Path) {
					return nil, harnessConfigError("invalid file in harness seal %s", name)
				}
				for _, skill := range skills {
					if strings.EqualFold(file.Path, skill.path) {
						claims = append(claims, file.Path)
					}
				}
			}
			if len(claims) == 0 {
				return nil, harnessConfigError("cannot establish shared skills for harness seal %s", name)
			}
		}
		if err := harnessCheckPeerFiles(found, harnessInstallAdapters[args.Harness], filepath.Clean(args.Home), claims, stat); err != nil {
			return nil, err
		}
	}
	// An interrupted install can leave a plain inventory before its config seal.
	if bound == nil {
		dir := filepath.Join(harnessSealDirectoryName, "skills")
		infos, err := fs.ReadDir(state.FS(), dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for _, e := range infos {
			if !strings.HasSuffix(e.Name(), ".json") || e.Name() == args.Harness+".json" {
				continue
			}
			if info, err := state.Lstat(filepath.Join(harnessSealDirectoryName, e.Name())); err != nil || !info.Mode().IsRegular() {
				return nil, harnessConfigError("unfinished skill install at %s", e.Name())
			}
		}
	}
	return found, nil
}

// Compare the physical files as well as the directory entries. Distinct scope roots can still
// share a subdirectory, a file symlink or a hard link. A configuration collision blocks removal.
// A shared skill is kept, even when the peer's modern seal only implies the skill location.
func harnessCheckPeerFiles(found map[string]bool, adapter harnessInstallAdapter, home string, claims []string, stat func(string) (os.FileInfo, error)) error {
	skills := harnessUninstallSkillFiles(adapter.skillDirectory(home, ""))
	targets := append(adapter.files(home, ""), skills...)
	for _, claim := range claims {
		for _, target := range targets {
			same, err := ownedSameEntry(target.path, claim, stat)
			if err != nil {
				return err
			}
			if !same {
				continue
			}
			if _, skill := target.kind.(*harnessSkillFile); !skill {
				return harnessConfigError("harness config %s is also used by another install", target.path)
			}
			found[target.path] = true
		}
	}
	return nil
}

func ownedSameEntry(local, remote string, stat func(string) (os.FileInfo, error)) (bool, error) {
	if local == remote {
		return true, nil
	}
	// Also check the directory when the last removal has already made the file absent.
	if strings.EqualFold(filepath.Base(local), filepath.Base(remote)) {
		current, err := stat(filepath.Dir(local))
		if err != nil && !errors.Is(err, os.ErrNotExist) || err == nil && !current.IsDir() {
			return false, harnessConfigError("cannot establish harness directory identity for %s", local)
		}
		peer, err := stat(filepath.Dir(remote))
		if err != nil && !errors.Is(err, os.ErrNotExist) || err == nil && !peer.IsDir() {
			return false, harnessConfigError("cannot establish peer directory identity for %s", remote)
		}
		if current != nil && peer != nil && os.SameFile(current, peer) {
			return true, nil
		}
	}
	current, err := stat(local)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !current.Mode().IsRegular() {
		return false, harnessConfigError("cannot establish harness file identity at %s", local)
	}
	peer, err := stat(remote)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !peer.Mode().IsRegular() {
		return false, harnessConfigError("cannot establish peer file identity at %s", remote)
	}
	return os.SameFile(current, peer), nil
}

func harnessProjectConflict(state *os.Root, harness string, home string) error {
	project := filepath.Join(harnessSealDirectoryName, harnessProjectSealName(harness, home))
	if _, err := state.Lstat(project); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return harnessConfigError("harness config is also used by a project install at %s", home)
	}
	return nil
}

// Reconstruct the only eligible paths directly from the selected scope. The independently witnessed
// journal binds the exact subset authorized by the preview. A completion bit cannot substitute for
// checking every transition, even when a previous removal already retired the seal.
func (self *HarnessUninstallPlan) checkUninstallResult(state *os.Root) error {
	pending := self.ownership.Uninstalling
	if pending == nil || !pending.matches(&self.args) || pending.Files == nil {
		return harnessConfigError("missing harness uninstall transitions for this scope")
	}
	if err := harnessProjectConflict(state, self.args.Harness, pending.Home); err != nil {
		return err
	}
	shared, err := ownedSharedSkills(state, &self.args)
	if err != nil {
		return err
	}
	home, err := self.scope.open(pending.Home)
	if err != nil {
		return err
	}
	defer home.Close()
	adapter := harnessInstallAdapters[self.args.Harness]
	skills := harnessUninstallSkillFiles(adapter.skillDirectory(pending.Home, ""))
	found := 0
	for _, file := range append(adapter.files(pending.Home, ""), skills...) {
		path, err := filepath.Rel(pending.Home, file.path)
		if err != nil || !filepath.IsLocal(path) {
			return harnessConfigError("invalid harness uninstall scope")
		}
		change, ok := pending.Files[path]
		if !ok {
			continue
		}
		found++
		if !change.Before.Present || change.Before == change.After || !change.After.Present && change.After != (ownedFileState{}) {
			return harnessConfigError("invalid harness removal transition for %s", path)
		}
		if _, skill := file.kind.(*harnessSkillFile); skill {
			owner := self.ownership.Skills[path]
			if !self.scope.generated(owner) || owner.Written != change.Before.Digest || change.After.Present || shared[file.path] {
				return harnessConfigError("invalid harness skill removal for %s", path)
			}
		} else {
			owner := self.ownership.Config[path]
			if len(owner.Edits) == 0 || !owner.Created && !change.After.Present {
				return harnessConfigError("invalid harness config removal for %s", path)
			}
		}
		snapshot, err := ownedSnapshot(home, path, self.args.Ingest)
		if err != nil {
			return err
		}
		if snapshot.state != change.After {
			return harnessConfigError("harness uninstall did not reach the recorded result for %s", path)
		}
	}
	if found != len(pending.Files) {
		return harnessConfigError("harness uninstall lists files outside its owned scope")
	}
	return self.previewEmptySkills(home, shared, skills)
}
