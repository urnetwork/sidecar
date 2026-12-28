//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The ownership record, proof and retirement marker must all name the
// same adapter, even after an interrupted removal retires its config seal.
package mcp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/urnetwork/sidecar"
)

// Existing Codex records omit the domain. A new namespace must be explicit
// in the witnessed bytes. Its filenames come only from this closed set.
type harnessOwnershipDomain string

const (
	pairedOwnershipHarness                        = string(copilotOwnershipDomain)
	codexOwnershipDomain   harnessOwnershipDomain = ""
	copilotOwnershipDomain harnessOwnershipDomain = "copilot"
)

// Only the design fixture can opt a Copilot home into reversible writes.
// Registering a hook parser alone cannot grant authority over files.
type harnessOwnedScope interface {
	installScope() *harnessInstallScope
}

// Both adapters in the serial design fixture share this identity. A plan
// cannot outlive the registration or switch its home and state after preview.
type harnessInstallScope struct {
	registration        string
	home, state         string
	homeInfo, stateInfo os.FileInfo
	stat                func(os.FileInfo) (harnessFileIdentity, uint64, bool)
	pin                 func(*os.Root)
}

// The ordinary Codex writer has no registration. A private registration
// includes its own label in each record and retirement intent. This
// prevents the same Codex path being reinterpreted in ordinary mode once
// its creation witnesses are no longer pinned.
func (self *harnessInstallScope) ownershipRegistration() string {
	if self == nil {
		return ""
	}
	return self.registration
}

// A serial registration binds both adapters exclusively. Select the
// restriction before inspecting any supplied pathname. A different spelling
// can never opt this pair back into the ordinary installer's file access.
func harnessScopeFor(harness string) *harnessInstallScope {
	adapter, ok := harnessInstallAdapters[pairedOwnershipHarness].(harnessOwnedScope)
	if !ok {
		return nil
	}
	if harness == pairedOwnershipHarness || harness == codexHookHarness {
		return adapter.installScope()
	}
	return nil
}

func (self *harnessInstallScope) matches(home, state string) bool {
	if self == nil {
		return true
	}
	return home == self.home && state == self.state && sameInstallDirectory(home, self.homeInfo) && sameInstallDirectory(state, self.stateInfo)
}

func sameInstallDirectory(path string, expected os.FileInfo) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode().Perm() == 0o700 && os.SameFile(info, expected)
}

// Verify the directory handle itself, not just the name that was opened.
// Every later file operation on a restricted scope is relative to a verified
// handle. A subsequent substitution of the root cannot redirect the operation.
func (self *harnessInstallScope) open(path string) (*os.Root, error) {
	if self == nil {
		return openHarnessSkillStatusRoot(path)
	}
	var expected os.FileInfo
	switch path {
	case self.home:
		expected = self.homeInfo
	case self.state:
		expected = self.stateInfo
	default:
		return nil, harnessConfigError("install root is outside this scope")
	}
	root, err := openHarnessSkillStatusRoot(path)
	if err != nil {
		return nil, harnessConfigError("could not open the authorized install root")
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || !os.SameFile(info, expected) || !sameInstallDirectory(path, expected) {
		root.Close()
		return nil, harnessConfigError("install root changed since registration")
	}
	return root, nil
}

func harnessRecordsOwnership(harness string, home string, state string) bool {
	scope := harnessScopeFor(harness)
	return (harness == codexHookHarness || harness == pairedOwnershipHarness && scope != nil) && scope.matches(home, state)
}

func harnessRelativePath(root string, path string) (string, error) {
	relative, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(relative) {
		return "", harnessConfigError("harness install path is outside its home")
	}
	return relative, nil
}

// Called after checking the ordinary user install's eligibility.
func harnessDomain(harness string) harnessOwnershipDomain {
	switch harness {
	case codexHookHarness:
		return codexOwnershipDomain
	case pairedOwnershipHarness:
		return copilotOwnershipDomain
	default:
		panic("missing install ownership domain")
	}
}

func (self harnessOwnershipDomain) recordName() string {
	switch self {
	case codexOwnershipDomain:
		return codexInstallOwnershipName
	case copilotOwnershipDomain:
		return "copilot.install"
	default:
		panic("invalid install ownership domain")
	}
}

func (self harnessOwnershipDomain) proofName() string {
	return self.recordName() + ".proof"
}

// The exported file list and seal are a preview, not a way to supply
// different write targets to an already authorized private installation.
// Without the private registration, the release's Copilot CLI install is an
// ordinary unowned install like any other harness's.
func (self *HarnessInstallPlan) checkInstallScope() error {
	args := self.args
	scope := harnessScopeFor(args.Harness)
	if scope != self.scope || !scope.matches(args.Home, args.StateDirectory) {
		return harnessConfigError("install ownership is unavailable for this scope")
	}
	if scope == nil {
		return nil
	}
	digest, err := harnessInstallSealDigest(self.Seal)
	if err != nil || digest != self.scopedSeal || len(self.Files) != len(self.scopedFiles) {
		return harnessConfigError("install preview changed since planning")
	}
	for i, file := range self.Files {
		if file == nil || file.file != self.scopedFiles[i] || file.Path != self.scopedFiles[i].path {
			return harnessConfigError("install file changed since planning")
		}
	}
	return nil
}

// Only the two private ordinary installs can share a creation decision. A
// seal by itself can keep a skill but cannot make an existing file ours.
// A crash at any journal boundary must be recovered on that side before
// starting a transaction for the other adapter.
func (self *harnessInstallScope) peer(state *os.Root, harness, instance, executable string, ingest *sidecar.SidecarIngestSettings) (*harnessInstallOwnership, error) {
	if self == nil {
		return nil, nil
	}
	other := codexHookHarness
	if harness == codexHookHarness {
		other = pairedOwnershipHarness
	}
	domain := harnessDomain(other)
	record, err := domain.readOwnership(state, ingest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seal, err := readOwnedInstallSeal(state, other, ingest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if record == nil && seal == nil {
		if _, err := domain.readProof(state, ingest); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, harnessConfigError("finish the %s ownership transaction before changing shared skills", other)
	}
	if instance == sidecar.DefaultSidecarSettings().Instance {
		instance = ""
	}
	if record == nil || record.Installing != nil || record.Uninstalling != nil || !record.matches(seal) ||
		seal.Harness != other || seal.Instance != instance || seal.Home != self.home || seal.ProjectDirectory != "" ||
		seal.UrPath != executable || seal.Gateway != nil {
		return nil, harnessConfigError("shared skills need a completed %s install in this scope", other)
	}
	settled, err := record.settled(state, ingest)
	if err != nil || !settled {
		return nil, harnessConfigError("finish the %s ownership proof before changing shared skills", other)
	}
	adapter := harnessInstallAdapters[other]
	files, _, ok := harnessSealedConfigFiles(seal, adapter)
	if !ok || len(files) != len(seal.Files) {
		return nil, harnessConfigError("invalid %s install seal", other)
	}
	for _, file := range harnessSkillFiles(adapter.skillDirectory(self.home, ""), "", &harnessTemplate{supportSkill: seal.SupportSkill}) {
		path, err := harnessRelativePath(self.home, file.path)
		if _, found := record.Skills[path]; err != nil || !found {
			return nil, harnessConfigError("missing %s skill ownership", other)
		}
	}
	return record, nil
}

// Join only an unchanged file from a verified peer at this exact path.
// A shared directory needs the original creator's witnessed identity too.
// The source proof is committed inside the joining install's own journal
// before the first file is written. Neither uninstall has to edit its peer.
func (self *harnessInstallScope) joinSkill(home *os.Root, record *harnessInstallOwnership, path string, file *HarnessFilePlan, peer *harnessInstallOwnership) error {
	if file.Existed && file.Changed() {
		return harnessConfigError("refusing to replace an existing skill at %s", path)
	}
	owner := record.Skills[path]
	if owner.Directory != nil {
		same, err := self.sameSkillDirectory(home, path, owner.Directory)
		if err != nil || !same {
			return harnessConfigError("the skill directory changed before reinstalling %s", path)
		}
	}
	if peer == nil {
		return nil
	}
	other, ok := peer.Skills[path]
	if !ok {
		return nil
	}
	if !file.Existed || other.Written != owner.Written {
		return harnessConfigError("shared skill changed before installation at %s", path)
	}
	if self.generated(other) && !self.generated(owner) {
		harness := codexHookHarness
		if peer.Domain == copilotOwnershipDomain {
			harness = pairedOwnershipHarness
		}
		if other.Directory != nil {
			same, err := self.sameSkillDirectory(home, path, other.Directory)
			if err != nil || !same {
				return harnessConfigError("the shared skill directory changed at %s", path)
			}
			owner.Directory = other.Directory
		}
		owner.Shared = &harnessSkillOrigin{Harness: harness, Record: peer.digest}
		record.Skills[path] = owner
	}
	return nil
}

// The proof records a physical directory identity only after an exclusive
// creation. Merely observing the directory during retry is insufficient.
func (self *HarnessInstallPlan) prepareSkillDirectory(state, home *os.Root, record *harnessInstallOwnership, path string) error {
	skill := record.Skills[path]
	if identity := self.scope.directoryWitness(skill); identity != nil {
		same, err := self.scope.sameSkillDirectory(home, path, identity)
		if err != nil || !same {
			return harnessConfigError("skill directory changed while resuming %s", path)
		}
		return nil
	}
	dir := filepath.Dir(path)
	if err := home.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	harnessInstallStep(path)
	if err := home.Mkdir(dir, 0o700); errors.Is(err, os.ErrExist) {
		// A crash or another writer may have left this name. Without a
		// recorded identity, leave the directory with the user.
		info, err := home.Lstat(dir)
		if err != nil || !info.IsDir() {
			return harnessConfigError("the skill needs a real directory at %s", dir)
		}
		skill.CreatedDir = false
	} else if err != nil {
		return err
	} else {
		harnessInstallStep(path)
		harnessSyncDirectory(home, filepath.Dir(dir))
		if self.scope == nil {
			identity, err := ordinarySkillDirectory(home, dir)
			if err != nil {
				return err
			}
			skill.LocalDirectory = identity
			skill.CreatedDir = identity != nil
		} else {
			pin, err := home.OpenRoot(dir + string(filepath.Separator) + ".")
			if err != nil {
				return err
			}
			self.scope.pin(pin)
			info, err := pin.Stat(".")
			if err != nil {
				return err
			}
			identity, _, ok := self.scope.stat(info)
			if !ok {
				return harnessConfigError("cannot identify the created skill directory at %s", dir)
			}
			same, err := self.scope.sameSkillDirectory(home, path, &identity)
			if err != nil || !same {
				return harnessConfigError("the created skill directory changed at %s", dir)
			}
			skill.Directory = &identity
		}
	}
	record.Skills[path] = skill
	return record.write(state, self.args.Ingest)
}

// Across independent processes an inode can be reused. Also require its
// creation time. Filesystems without this evidence keep their directories.
func ordinarySkillDirectory(home *os.Root, dir string) (*harnessFileIdentity, error) {
	info, err := home.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, nil
	}
	f, err := openHarnessSkillStatusFile(home, dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, current) {
		return nil, harnessConfigError("skill directory changed at %s", dir)
	}
	identity, err := localSkillDirectoryIdentity(f, current)
	if err != nil {
		return nil, err
	}
	if identity.Inode == 0 || identity.BirthUnixNano == 0 {
		return nil, nil
	}
	return &identity, nil
}

func (self *harnessInstallScope) sameSkillDirectory(home *os.Root, path string, expected *harnessFileIdentity) (bool, error) {
	if self == nil {
		current, err := ordinarySkillDirectory(home, filepath.Dir(path))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return current != nil && *current == *expected, err
	}
	info, err := home.Lstat(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, nil
	}
	identity, _, ok := self.stat(info)
	if !ok {
		return false, harnessConfigError("cannot identify the skill directory for %s", path)
	}
	return identity == *expected, nil
}

// An already absent file has no removal transition. Preview only its
// witnessed, empty directory, and persist that separate decision before
// any file writes. Reconstruct every journal key from the current adapter
// even when a completed removal has already retired the seal.
func (self *HarnessUninstallPlan) previewEmptySkills(home *os.Root, shared map[string]bool, skills []*harnessFile) error {
	pending := self.ownership.Uninstalling
	if self.scope != nil && pending != nil && len(pending.EmptySkills) == 0 {
		return nil
	}
	remaining := map[string]harnessFileIdentity{}
	found := 0
	for _, file := range skills {
		path, err := harnessRelativePath(self.args.Home, file.path)
		if err != nil {
			return err
		}
		owner := self.ownership.Skills[path]
		identity := self.scope.directoryWitness(owner)
		eligible := self.scope.generated(owner) && identity != nil && !shared[file.path]
		directoryOnly := false
		if pending != nil {
			expected, listed := pending.EmptySkills[path]
			change, editing := pending.Files[path]
			if listed {
				directoryOnly = true
				found++
				if editing || !eligible || expected != *identity {
					return harnessConfigError("invalid pending skill directory removal for %s", path)
				}
			} else if self.scope != nil || !editing || change.After.Present {
				continue
			}
		}
		if !eligible {
			continue
		}
		if _, err := home.Lstat(path); err == nil {
			if directoryOnly {
				return harnessConfigError("the skill returned during uninstall at %s", path)
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		same, err := self.scope.sameSkillDirectory(home, path, identity)
		if err != nil {
			return err
		}
		if !same {
			continue
		}
		contents, err := fs.ReadDir(home.FS(), filepath.Dir(path))
		if err != nil {
			return err
		}
		if len(contents) == 0 {
			remaining[path] = *identity
		}
	}
	if pending != nil && found != len(pending.EmptySkills) {
		return harnessConfigError("pending skill directory is outside the installed scope")
	}
	if len(remaining) == 0 {
		remaining = nil
	}
	self.emptySkills = remaining
	return nil
}

// Run after checking the complete journal, before seal retirement. A
// retry sees the skill's unlink in the journal even if none of the plan's
// file changes remain to apply. Leave new, nonempty and unproved directories.
func (self *HarnessUninstallPlan) removeEmptySkillDirectories() error {
	home, err := self.scope.open(self.args.Home)
	if err != nil {
		return err
	}
	defer home.Close()
	pending := self.ownership.Uninstalling
	targets := map[string]harnessFileIdentity{}
	for path, identity := range self.emptySkills {
		// For a resumed ordinary uninstall the file transition already
		// authorizes cleanup. Its directory is now visible in the preview.
		if _, editing := pending.Files[path]; self.scope == nil && editing {
			continue
		}
		if recorded, ok := pending.EmptySkills[path]; !ok || recorded != identity {
			return harnessConfigError("missing witnessed skill directory at %s", path)
		}
		targets[path] = identity
	}
	for path, change := range pending.Files {
		skill, ok := self.ownership.Skills[path]
		identity := self.scope.directoryWitness(skill)
		if !ok || change.After.Present || identity == nil || !self.scope.generated(skill) {
			continue
		}
		targets[path] = *identity
	}
	for path, identity := range targets {
		same, err := self.scope.sameSkillDirectory(home, path, &identity)
		if err != nil {
			return err
		}
		if !same {
			continue
		}
		dir := filepath.Dir(path)
		entries, err := fs.ReadDir(home.FS(), dir)
		if err != nil {
			return err
		}
		if len(entries) != 0 {
			continue
		}
		same, err = self.scope.sameSkillDirectory(home, path, &identity)
		if err != nil {
			return err
		}
		if same {
			if err := harnessRemoveInstalledFile(home, dir); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
