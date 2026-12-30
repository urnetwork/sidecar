//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/urnetwork/sidecar"
)

// Each transition distinguishes absence from an empty file. Persisted before any file edits, it lets a retry
// recognize an applied edit without treating a third state as its own work.
type ownedFileState struct {
	Present bool              `json:"present"`
	Digest  [sha256.Size]byte `json:"sha256"`
}

type ownedFileTransition struct {
	Before ownedFileState `json:"before"`
	After  ownedFileState `json:"after"`
}

type harnessPendingInstall struct {
	PreviousSeal [sha256.Size]byte              `json:"previous_seal_sha256"`
	Files        map[string]ownedFileTransition `json:"files"`
}

type harnessPendingUninstall struct {
	Instance string                         `json:"instance"`
	Home     string                         `json:"home"`
	UrPath   string                         `json:"ur_path"`
	Files    map[string]ownedFileTransition `json:"files"`
	// Directory-only removals are keyed by the already absent skill.
	// Never invent a file transition for a file that was never unlinked.
	EmptySkills map[string]harnessFileIdentity `json:"empty_skill_directories,omitempty"`
	Complete    bool                           `json:"complete,omitempty"`
}

func ownedStateOf(content []byte, present bool) ownedFileState {
	if !present {
		return ownedFileState{}
	}
	return ownedFileState{Present: true, Digest: sha256.Sum256(content)}
}

type ownedFileSnapshot struct {
	state   ownedFileState
	content []byte
	info    os.FileInfo
}

func ownedSnapshot(root *os.Root, path string, ingest *sidecar.SidecarIngestSettings) (ownedFileSnapshot, error) {
	content, info, err := readOwnedInstallFile(root, path, ingest)
	if errors.Is(err, os.ErrNotExist) {
		for dir := filepath.Dir(path); dir != "."; dir = filepath.Dir(dir) {
			parent, err := root.Lstat(dir)
			if err == nil && !parent.IsDir() {
				return ownedFileSnapshot{}, harnessConfigError("%s is not a real harness install directory", dir)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return ownedFileSnapshot{}, err
			}
		}
		return ownedFileSnapshot{}, nil
	}
	if err != nil {
		return ownedFileSnapshot{}, err
	}
	return ownedFileSnapshot{state: ownedStateOf(content, true), content: content, info: info}, nil
}

func (self *HarnessInstallPlan) installPending(sealed *HarnessSeal) (bool, error) {
	args := self.args
	if !filepath.IsAbs(args.StateDirectory) {
		return false, nil
	}
	state, err := openHarnessSkillStatusRoot(filepath.Clean(args.StateDirectory))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer state.Close()
	ownership, err := harnessDomain(args.Harness).readOwnership(state, args.Ingest)
	if errors.Is(err, os.ErrNotExist) {
		return harnessRepairRetirement(state, args), nil
	}
	if err != nil {
		return false, err
	}
	if ownership.Installing != nil || ownership.Uninstalling != nil {
		return true, nil
	}
	if self.template.gateway != nil || self.template.telemetry != nil || !self.Seal.equal(sealed) {
		return false, nil
	}
	return self.previewProof(state, ownership, sealed)
}

// A stock repair may have retired ownership before replacing an earlier seal. An exact
// retirement proof alone allows finishing that cleanup, never adopting the old seal.
func harnessRepairRetirement(state *os.Root, args *HarnessInstallArgs) bool {
	proof, err := harnessDomain(args.Harness).readProof(state, args.Ingest)
	return err == nil && proof == harnessDomain(args.Harness).retirementProof(proof.Current, args.Instance, args.Home, args.UrPath)
}

// The managed ordinary user install and the uninstall serialize within this process. Callers must keep other
// installers and harness writers quiescent during the actual replacements.
func (self *HarnessInstallPlan) writeOwnedInstall() (bool, error) {
	args := self.args
	if !filepath.IsAbs(args.Home) || filepath.Clean(args.Home) != args.Home || !filepath.IsAbs(args.StateDirectory) {
		return false, nil
	}
	if err := self.checkInstallScope(); err != nil {
		return true, err
	}
	if self.scope == nil {
		if err := os.MkdirAll(args.StateDirectory, 0o700); err != nil {
			return true, err
		}
	}
	state, err := self.scope.open(filepath.Clean(args.StateDirectory))
	if err != nil {
		return true, err
	}
	defer state.Close()
	record, err := harnessDomain(args.Harness).readOwnership(state, args.Ingest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, err
	}
	if record != nil && record.Uninstalling != nil {
		return true, harnessConfigError("finish the pending harness uninstall before installing again")
	}
	if record != nil && record.Inventory != "" && self.skillRecord == nil {
		return true, harnessConfigError("reinstall with the release skill inventory")
	}
	if self.template.gateway != nil {
		if record != nil && record.Installing != nil {
			return true, harnessConfigError("finish the pending ordinary user install before installing the gateway")
		}
		return false, nil
	}
	seal, err := readOwnedInstallSeal(state, args.Harness, args.Ingest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		if record == nil {
			// The ordinary installer may repair a legacy seal whose first writes were never recorded.
			return false, nil
		}
		return true, err
	}
	if seal != nil && seal.Instance != self.template.instance {
		return true, harnessConfigError("harness install seal names another instance")
	}
	if self.scope != nil && seal != nil {
		// A design fixture never repairs or adopts a pre-ownership install.
		if record == nil || seal.Harness != args.Harness || seal.Home != args.Home || seal.ProjectDirectory != "" ||
			seal.UrPath != args.UrPath || seal.Gateway != nil || record.Installing == nil && !record.matches(seal) {
			return true, harnessConfigError("%s install has no matching first-write ownership", args.Harness)
		}
	}
	if record == nil && seal != nil {
		if seal.Harness == args.Harness && seal.ProjectDirectory == "" && seal.Gateway == nil &&
			seal.Home == args.Home && seal.UrPath == args.UrPath && harnessRepairRetirement(state, args) {
			path := filepath.Join(harnessSealDirectoryName, harnessDomain(args.Harness).proofName())
			if err := harnessRemoveInstalledFile(state, path); err != nil {
				return true, err
			}
			if seal.equal(self.Seal) {
				for _, file := range self.Files {
					if file.Changed() {
						return false, nil
					}
				}
				return true, nil
			}
		}
		return false, nil
	}
	if record != nil && record.Installing == nil && !record.matches(seal) {
		if seal == nil {
			return true, harnessConfigError("harness install ownership remains without its seal")
		}
		// A stock repair can publish the old digest again. Retire unprovable ownership before that repair.
		return false, record.retire(state, args.Ingest, args.Instance, args.Home, args.UrPath)
	}
	home, err := self.scope.open(args.Home)
	if err != nil {
		return true, err
	}
	defer home.Close()
	if record == nil || record.Installing == nil {
		record, err = self.prepareOwnedInstall(state, home, seal, record)
		if err != nil || record == nil {
			return record != nil, err
		}
	} else if _, err := self.scope.peer(state, args.Harness, args.Instance, args.UrPath, args.Ingest); err != nil {
		return true, err
	}
	if record.Installing == nil {
		// An unchanged install may have stopped just before the last
		// acknowledgement of its proof. No harness file needs a rewrite.
		return true, record.commitProof(state, args.Ingest)
	}
	return true, self.resumeOwnedInstall(state, home, seal, record)
}

// Prepare ownership and publish it before publishing any changes to the harness files.
func (self *HarnessInstallPlan) prepareOwnedInstall(state, home *os.Root, seal *HarnessSeal, prior *harnessInstallOwnership) (*harnessInstallOwnership, error) {
	peer, err := self.scope.peer(state, self.args.Harness, self.args.Instance, self.args.UrPath, self.args.Ingest)
	if err != nil {
		return nil, err
	}
	builder := self.harnessInstallOwnership(seal, prior)
	if self.skillRecord != nil {
		builder.recorded.Inventory = harnessWrittenSkill(self.skillRecord.after)
		builder.recorded.Skills = map[string]harnessSkillOwner{}
	}
	target, err := harnessInstallSealDigest(self.Seal)
	if err != nil {
		return nil, err
	}
	previous, err := harnessInstallSealDigest(seal)
	if err != nil {
		return nil, err
	}
	pending := &harnessPendingInstall{PreviousSeal: previous, Files: map[string]ownedFileTransition{}}
	ingest := self.args.Ingest
	changes := false
	for _, planned := range self.Files {
		path, err := self.ownedRelativePath(planned.Path)
		if err != nil {
			return nil, err
		}
		if _, skill := planned.file.kind.(*harnessSkillFile); skill && !planned.Remove && prior != nil && self.scope == nil {
			// Reinstalling into a replacement directory cannot adopt its files.
			owner := prior.Skills[path]
			if owner.LocalDirectory == nil {
				owner.CreatedDir = false
			} else {
				same, err := self.scope.sameSkillDirectory(home, path, owner.LocalDirectory)
				if err != nil {
					return nil, err
				}
				if !same {
					owner = harnessSkillOwner{}
				}
			}
			builder.recorded.Skills[path] = owner
		}
		if _, skill := planned.file.kind.(*harnessSkillFile); skill && self.skillRecord != nil {
			// The plain inventory's writer already journals the individual rename.
			// Never promote an unchanged personal file to a witnessed creation.
			if err := self.checkSkillFile(planned); err != nil {
				return nil, err
			}
			changes = changes || planned.Changed()
			if !planned.Remove {
				if !builder.record(home, planned, self.template, ingest) {
					return nil, harnessConfigError("cannot establish ownership of %s", planned.Path)
				}
			}
			continue
		}
		snapshot, err := ownedSnapshot(home, path, ingest)
		if err != nil {
			return nil, err
		}
		after, err := harnessApplyTemplate(planned.file, snapshot.content, self.template, ingest)
		if err != nil {
			return nil, harnessFileError(planned.Path, err)
		}
		if snapshot.state.Present != planned.Existed || !bytes.Equal(snapshot.content, planned.Before) {
			self.noteReplanned(planned.Path)
		}
		file := &HarnessFilePlan{Path: planned.Path, file: planned.file, Existed: snapshot.state.Present, Before: snapshot.content, After: after}
		if !builder.record(home, file, self.template, ingest) {
			if self.scope != nil || self.args.Harness != codexHookHarness {
				return nil, harnessConfigError("cannot establish a reversible edit for %s", planned.Path)
			}
			// A stock repair can restore bytes matching the old record without proving who recreated the file.
			if prior != nil {
				return nil, prior.retire(state, ingest, self.args.Instance, self.args.Home, self.args.UrPath)
			}
			return nil, nil
		}
		if _, skill := planned.file.kind.(*harnessSkillFile); skill && self.scope != nil {
			if err := self.scope.joinSkill(home, &builder.recorded, path, file, peer); err != nil {
				return nil, err
			}
		}
		next := ownedStateOf(after, true)
		changes = changes || snapshot.state != next
		pending.Files[path] = ownedFileTransition{Before: snapshot.state, After: next}
	}
	record := &builder.recorded
	if prior != nil {
		record.digest = prior.digest
	}
	record.Seal = target
	if self.scope != nil && !changes && prior != nil && prior.matches(self.Seal) {
		return prior, nil
	}
	if !changes && prior != nil && record.sameInstall(prior) {
		return nil, nil
	}
	record.Installing = pending
	if err := record.write(state, ingest); err != nil {
		return nil, err
	}
	return record, nil
}

func (self *HarnessInstallPlan) ownedRelativePath(path string) (string, error) {
	return harnessRelativePath(self.args.Home, path)
}

type ownedInstallChange struct {
	path    string
	before  ownedFileState
	after   []byte
	newMode os.FileMode
}

// Records file again where another program wrote beside ur's entries since the install stopped, as Codex does when the
// person trusts ur's hooks. False where those entries do not stand as ur wrote them.
func (self *HarnessInstallPlan) rerecordOwnedFile(home *os.Root, record *harnessInstallOwnership, path string, file *HarnessFilePlan) bool {
	if _, skill := file.file.kind.(*harnessSkillFile); skill || self.scope != nil || !bytes.Equal(file.Before, file.After) {
		return false
	}
	builder := &harnessOwnershipBuilder{recorded: harnessInstallOwnership{Config: map[string]harnessConfigOwner{}}, prior: record,
		template: self.template, home: self.args.Home}
	if !builder.record(home, file, self.template, self.args.Ingest) {
		return false
	}
	record.Config[path] = builder.recorded.Config[path]
	return true
}

func (self *HarnessInstallPlan) resumeOwnedInstall(state, home *os.Root, seal *HarnessSeal, record *harnessInstallOwnership) error {
	ingest := self.args.Ingest
	current, err := harnessInstallSealDigest(seal)
	if err != nil {
		return err
	}
	pending := record.Installing
	files := self.Files
	if self.skillRecord != nil {
		if record.Inventory != harnessWrittenSkill(self.skillRecord.after) {
			return harnessConfigError("resume the install with the confirmed release skill inventory")
		}
		files = nil
		for _, file := range self.Files {
			if _, skill := file.file.kind.(*harnessSkillFile); !skill {
				files = append(files, file)
			}
		}
	} else if record.Inventory != "" {
		return harnessConfigError("missing release inventory while recovering installation")
	}
	if !record.matches(self.Seal) || current != pending.PreviousSeal && current != record.Seal || len(pending.Files) != len(files) {
		return harnessConfigError("resume the harness install with its original scope and settings")
	}
	var changes []ownedInstallChange
	rerecorded := false
	for _, planned := range files {
		path, err := self.ownedRelativePath(planned.Path)
		if err != nil {
			return err
		}
		transition, ok := pending.Files[path]
		if !ok || !transition.After.Present {
			return harnessConfigError("invalid pending harness install file %s", path)
		}
		snapshot, err := ownedSnapshot(home, path, ingest)
		if err != nil {
			return err
		}
		if identity := self.scope.directoryWitness(record.Skills[path]); identity != nil {
			same, err := self.scope.sameSkillDirectory(home, path, identity)
			if err != nil || !same {
				return harnessConfigError("skill directory changed during installation at %s", path)
			}
		}
		if snapshot.state == transition.After {
			continue
		}
		after, err := harnessApplyTemplate(planned.file, snapshot.content, self.template, ingest)
		if snapshot.state != transition.Before {
			if err != nil || !self.rerecordOwnedFile(home, record, path, &HarnessFilePlan{Path: planned.Path, file: planned.file,
				Existed: snapshot.state.Present, Before: snapshot.content, After: after}) {
				return harnessConfigError("%s changed during the pending harness install", path)
			}
			rerecorded = true
			pending.Files[path] = ownedFileTransition{Before: snapshot.state, After: snapshot.state}
			continue
		}
		if err != nil || ownedStateOf(after, true) != transition.After {
			return harnessConfigError("pending harness edit for %s cannot be reproduced", path)
		}
		changes = append(changes, ownedInstallChange{path: path, before: snapshot.state, after: after, newMode: planned.file.mode})
	}
	if rerecorded {
		if err := record.write(state, ingest); err != nil {
			return err
		}
	}
	if err := record.commitProof(state, ingest); err != nil {
		return err
	}
	for _, change := range changes {
		snapshot, err := ownedSnapshot(home, change.path, ingest)
		if err != nil {
			return err
		}
		if snapshot.state != change.before {
			return harnessConfigError("%s changed during the pending harness install", change.path)
		}
		if record.Skills[change.path].CreatedDir {
			if err := self.prepareSkillDirectory(state, home, record, change.path); err != nil {
				return err
			}
		} else if err := home.MkdirAll(filepath.Dir(change.path), 0o700); err != nil {
			return err
		}
		harnessInstallStep(change.path)
		mode := change.newMode
		if snapshot.info != nil {
			mode = snapshot.info.Mode().Perm()
		}
		if err := harnessReplaceFile(home, change.path, change.after, mode); err != nil {
			return fmt.Errorf("%s: %w", change.path, err)
		}
	}
	if self.skillRecord != nil {
		for _, file := range self.Files {
			if _, skill := file.file.kind.(*harnessSkillFile); skill {
				path, err := self.ownedRelativePath(file.Path)
				if err != nil {
					return err
				}
				if !file.Remove && record.Skills[path].CreatedDir {
					// Persist the directory creation before the inventory stages its file.
					if err := self.prepareSkillDirectory(state, home, record, path); err != nil {
						return err
					}
				}
				if err := self.writeFile(file); err != nil {
					return err
				}
			}
		}
		if err := self.publishSkillInventory(); err != nil {
			return err
		}
	}
	encoded, err := encodeHarnessSeal(self.Seal)
	if err != nil {
		return err
	}
	sealPath := filepath.Join(harnessSealDirectoryName, self.args.Harness+".json")
	if err := harnessReplaceFile(state, sealPath, encoded, 0o600); err != nil {
		return err
	}
	record.Installing = nil
	return record.write(state, ingest)
}
