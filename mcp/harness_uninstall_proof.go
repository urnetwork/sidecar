//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"github.com/urnetwork/sidecar"
)

// This local witness covers all first-write decisions and both journals, independently of the strict
// configuration seal. It detects a changed or copied record. Like the seal, it assumes another writer
// cannot replace every local witness together. Skills never enter config_sha256.
const codexOwnershipProofName = codexInstallOwnershipName + ".proof"

type harnessOwnershipProof struct {
	Current [sha256.Size]byte
	Next    [sha256.Size]byte
}

func (self harnessOwnershipProof) bytes() []byte {
	payload := append(append([]byte{}, self.Current[:]...), self.Next[:]...)
	check := sha256.Sum256(payload)
	return append(payload, check[:]...)
}

func (self harnessOwnershipDomain) readProof(state *os.Root, ingest *sidecar.SidecarIngestSettings) (harnessOwnershipProof, error) {
	var proof harnessOwnershipProof
	path := filepath.Join(harnessSealDirectoryName, self.proofName())
	content, _, err := readOwnedInstallFile(state, path, ingest)
	if err != nil {
		return proof, err
	}
	if len(content) != len(proof.Current)+len(proof.Next)+sha256.Size {
		return proof, harnessConfigError("invalid harness ownership proof at %s", path)
	}
	copy(proof.Current[:], content)
	copy(proof.Next[:], content[len(proof.Current):])
	if !bytes.Equal(content, proof.bytes()) {
		return proof, harnessConfigError("damaged harness ownership proof at %s", path)
	}
	return proof, nil
}

func (self harnessOwnershipDomain) readOwnership(state *os.Root, ingest *sidecar.SidecarIngestSettings) (*harnessInstallOwnership, error) {
	path := filepath.Join(harnessSealDirectoryName, self.recordName())
	content, _, err := readOwnedInstallFile(state, path, ingest)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(content)
	proof, err := self.readProof(state, ingest)
	if err != nil || digest != proof.Current && digest != proof.Next {
		return nil, harnessConfigError("harness install ownership at %s does not match its independent proof", path)
	}
	record := &harnessInstallOwnership{}
	if json.Unmarshal(content, record) != nil || record.Domain != self || record.Version != 1 || record.Installing != nil && record.Uninstalling != nil {
		return nil, harnessConfigError("harness install ownership has an unsupported format")
	}
	scope := harnessScopeFor(pairedOwnershipHarness)
	if record.Registration != scope.ownershipRegistration() {
		return nil, harnessConfigError("harness install ownership belongs to another registration")
	}
	for _, skill := range record.Skills {
		// Older design fixtures had no registration label. Their shared origin
		// and directory identity can only be used under active pins.
		if scope == nil && (skill.Shared != nil || skill.Directory != nil) {
			return nil, harnessConfigError("harness install ownership requires its private registration")
		}
		if id := skill.LocalDirectory; id != nil && (scope != nil || !skill.Created || !skill.CreatedDir || id.Inode == 0 || id.BirthUnixNano == 0) {
			return nil, harnessConfigError("invalid local skill directory ownership")
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil || !bytes.Equal(content, append(encoded, '\n')) {
		return nil, harnessConfigError("harness install ownership is not in its original format")
	}
	record.digest = digest
	return record, nil
}

// Use an exclusive link for a new name. An interruption cannot leave partially written metadata at that name.
func publishOwnedMetadata(state *os.Root, path string, content []byte) error {
	temporary := path + "." + rand.Text()
	file, err := state.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer state.Remove(temporary)
	if _, err = file.Write(content); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	harnessInstallStep(path)
	if err := state.Link(temporary, path); err != nil {
		return err
	}
	harnessInstallStep(path)
	harnessSyncDirectory(state, harnessSealDirectoryName)
	return nil
}

// Publish permission for the exact old and new bytes first, then the record, then just its new digest.
// Recovery reads only the record that actually reached disk. A first install with only a proof written
// can retry only the same proposed transaction, before any harness files have been edited.
func (self *harnessInstallOwnership) publish(state *os.Root, content []byte, ingest *sidecar.SidecarIngestSettings) error {
	path := filepath.Join(harnessSealDirectoryName, self.Domain.recordName())
	proofPath := filepath.Join(harnessSealDirectoryName, self.Domain.proofName())
	next := sha256.Sum256(content)
	transition := harnessOwnershipProof{Current: self.digest, Next: next}
	if self.digest == ([sha256.Size]byte{}) {
		if self.Installing == nil {
			return harnessConfigError("missing original harness ownership")
		}
		if err := publishOwnedMetadata(state, proofPath, transition.bytes()); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			previous, err := self.Domain.readProof(state, ingest)
			if err != nil || previous != transition {
				return harnessConfigError("harness ownership proof already exists at %s", proofPath)
			}
		}
		if err := publishOwnedMetadata(state, path, content); err != nil {
			return err
		}
	} else {
		old, err := self.Domain.readOwnership(state, ingest)
		if err != nil || old.digest != self.digest {
			return harnessConfigError("harness install ownership changed before publication")
		}
		if self.Uninstalling != nil && self.Uninstalling.Complete || old.Uninstalling != nil {
			if !old.sameInstall(self) || self.Uninstalling == nil || !self.Uninstalling.Complete {
				return harnessConfigError("invalid harness uninstall completion")
			}
			intent := *self.Uninstalling
			intent.Complete = false
			if !reflect.DeepEqual(&intent, old.Uninstalling) {
				return harnessConfigError("harness uninstall transitions changed before completion")
			}
		}
		if err := harnessReplaceFile(state, proofPath, transition.bytes(), 0o600); err != nil {
			return err
		}
		if err := harnessReplaceFile(state, path, content, 0o600); err != nil {
			return err
		}
	}
	self.digest = next
	return self.commitProof(state, ingest)
}

// Only the record's own writer may resolve the interval between publishing
// the two possible digests and acknowledging the one that reached disk.
func (self *harnessInstallOwnership) settled(state *os.Root, ingest *sidecar.SidecarIngestSettings) (bool, error) {
	proof, err := self.Domain.readProof(state, ingest)
	return proof == (harnessOwnershipProof{Current: self.digest}), err
}

// A writer resuming a crash between the second and third writes closes the prior digest before file edits.
func (self *harnessInstallOwnership) commitProof(state *os.Root, ingest *sidecar.SidecarIngestSettings) error {
	current, err := self.Domain.readOwnership(state, ingest)
	if err != nil || current.digest != self.digest {
		return harnessConfigError("harness install ownership changed before committing its proof")
	}
	path := filepath.Join(harnessSealDirectoryName, self.Domain.proofName())
	committed := harnessOwnershipProof{Current: self.digest}
	proof, err := self.Domain.readProof(state, ingest)
	if err != nil || proof.Current != self.digest && proof.Next != self.digest {
		return harnessConfigError("harness ownership proof changed before commit")
	}
	if proof == committed {
		return nil
	}
	return harnessReplaceFile(state, path, committed.bytes(), 0o600)
}

// A retirement keeps a scoped tombstone in the proof until both names are removed. With no record
// this authorizes only removal of the tombstone itself, never any config, skill or seal.
func (self harnessOwnershipDomain) retirementProof(digest [sha256.Size]byte, instance, home, executable string) harnessOwnershipProof {
	if instance == "" {
		instance = sidecar.DefaultSidecarSettings().Instance
	}
	label := "retire Codex ownership"
	if self == copilotOwnershipDomain {
		label = "retire Copilot ownership"
	}
	fields := []any{label, digest, instance, filepath.Clean(home), executable}
	if scope := harnessScopeFor(pairedOwnershipHarness); scope != nil {
		fields = append(fields, scope.ownershipRegistration())
	}
	intent, _ := json.Marshal(fields)
	return harnessOwnershipProof{Current: digest, Next: sha256.Sum256(intent)}
}

func (self *harnessInstallOwnership) retire(state *os.Root, ingest *sidecar.SidecarIngestSettings, instance, home, executable string) error {
	current, err := self.Domain.readOwnership(state, ingest)
	if err != nil || current.digest != self.digest {
		return harnessConfigError("harness install ownership changed before retirement")
	}
	proof := self.Domain.retirementProof(self.digest, instance, home, executable)
	path := filepath.Join(harnessSealDirectoryName, self.Domain.proofName())
	if err := harnessReplaceFile(state, path, proof.bytes(), 0o600); err != nil {
		return err
	}
	if err := harnessRemoveInstalledFile(state, filepath.Join(harnessSealDirectoryName, self.Domain.recordName())); err != nil {
		return err
	}
	return harnessRemoveInstalledFile(state, path)
}
