//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"crypto/sha256"
	"os"
	"path/filepath"
)

// A crash can leave a complete install record on either side of a
// two-digest transition. Consent to settle that proof authorizes only
// that one write. It cannot start a repair or replace any harness files.
type harnessProofPreview struct {
	state, home os.FileInfo
	record      [sha256.Size]byte
	proof       harnessOwnershipProof
	files       map[string]ownedFileState
}

// The file diff is empty and the install seal agrees with the plan.
// Bind the metadata prompt to the on-disk row and the exact two digests.
func (self *HarnessInstallPlan) previewProof(state *os.Root, owner *harnessInstallOwnership, sealed *HarnessSeal) (bool, error) {
	args := self.args
	proof, err := owner.Domain.readProof(state, args.Ingest)
	if err != nil || proof == (harnessOwnershipProof{Current: owner.digest}) {
		return false, err
	}
	if !filepath.IsAbs(args.Home) || filepath.Clean(args.Home) != args.Home ||
		filepath.Clean(args.StateDirectory) != args.StateDirectory ||
		!owner.matches(sealed) || !self.Seal.equal(sealed) ||
		proof.Current == ([sha256.Size]byte{}) || proof.Next == ([sha256.Size]byte{}) ||
		proof.Current != owner.digest && proof.Next != owner.digest ||
		proof == owner.Domain.retirementProof(owner.digest, args.Instance, args.Home, args.UrPath) {
		return false, harnessConfigError("cannot acknowledge a different or retiring install")
	}
	home, err := self.scope.open(args.Home)
	if err != nil {
		return false, err
	}
	defer home.Close()
	preview := &harnessProofPreview{record: owner.digest, proof: proof, files: map[string]ownedFileState{}}
	if preview.state, err = state.Stat("."); err != nil {
		return false, err
	}
	if preview.home, err = home.Stat("."); err != nil {
		return false, err
	}
	for _, file := range self.Files {
		if file.file == nil || file.file.path != file.Path {
			return false, harnessConfigError("invalid file in proof preview")
		}
		path, err := self.ownedRelativePath(file.file.path)
		if err != nil {
			return false, err
		}
		preview.files[path] = ownedStateOf(file.Before, file.Existed)
	}
	self.proofPreview = preview
	return true, nil
}

// Reopen the same directories and check the evidence again after
// confirmation. Another installer must remain quiescent during publication.
func (self *HarnessInstallPlan) acknowledgeProof() error {
	args, preview := self.args, self.proofPreview
	state, err := self.scope.open(args.StateDirectory)
	if err != nil {
		return err
	}
	defer state.Close()
	if current, err := state.Stat("."); err != nil || !os.SameFile(current, preview.state) {
		return harnessConfigError("state directory changed since the proof preview")
	}
	home, err := self.scope.open(args.Home)
	if err != nil {
		return err
	}
	defer home.Close()
	if current, err := home.Stat("."); err != nil || !os.SameFile(current, preview.home) {
		return harnessConfigError("home directory changed since the proof preview")
	}
	if _, err := self.scope.peer(state, args.Harness, args.Instance, args.UrPath, args.Ingest); err != nil {
		return err
	}
	for path, before := range preview.files {
		file, err := ownedSnapshot(home, path, args.Ingest)
		if err != nil || file.state != before {
			return harnessConfigError("%s changed since the proof preview", path)
		}
	}
	owner, err := harnessDomain(args.Harness).readOwnership(state, args.Ingest)
	if err != nil || owner.digest != preview.record {
		return harnessConfigError("install ownership changed since the proof preview")
	}
	sealed, err := readOwnedInstallSeal(state, args.Harness, args.Ingest)
	if err != nil || !owner.matches(sealed) || !self.Seal.equal(sealed) {
		return harnessConfigError("install seal changed since the proof preview")
	}
	if proof, err := owner.Domain.readProof(state, args.Ingest); err != nil || proof != preview.proof {
		return harnessConfigError("install proof changed since the proof preview")
	}
	return owner.commitProof(state, args.Ingest)
}
