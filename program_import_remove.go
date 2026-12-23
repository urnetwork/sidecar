//go:build !ios_extension && !sidecar_http

// A personal Remove concerns one verified installation. It has no operation
// on any thread, branch, pull request, grant to a different enclave, or run.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Resolved locally from the current signed program and enrolled instance.
// EntryId is the version retained as the predecessor of the removal.
type ProgramRemoveTarget struct {
	EntryId Id
	Subject Id
	Enclave *protocol.EnclaveFields
}

// Resolve and consume a single kind 22 approval for this subject. The host
// must check that the version and incarnation are still current before use.
// DeleteImport must delete that snapshot too and retain the supplied removed
// reference pending the signed write. Recover the receipt on a failed write.
type ProgramImportRemovalHost interface {
	ImportTarget(ctx context.Context, ref *ProgramImportReference) (*ProgramRemoveTarget, error)
	ApproveImportRemoval(ctx context.Context, entryId Id, action *StoredCanonicalAction, use func(*StoredCanonicalAction) error) error
	DeleteImport(ctx context.Context, entryId Id, before, removed *ProgramImportReference, action *StoredCanonicalAction) error
}

// The reference that the removal of an installed import signs.
func (self *ProgramImportReference) removal() *ProgramImportReference {
	removed := self.clone()
	removed.Enclave, removed.Snapshot, removed.Removed = "", "", true
	return removed
}

// The display can name what is removed without revealing other imports.
type ProgramImportRemoval struct {
	Name    string `json:"name"`
	Commit  string `json:"commit"`
	Enclave string `json:"enclave"`
	// What is deleted and what is kept, as each surface shows it before its one question (§43.16).
	Line   string        `json:"line"`
	Digest ProgramSha256 `json:"digest"`
}

// The current approval and a sealed reference resolve independently to the
// same enclave. A review for another incarnation is never interchangeable.
func (self *ProgramSettings) removal(ctx context.Context, name string) (*ProgramImportRemoval, *ProgramImportReference, *StoredCanonicalAction, Id, error) {
	if self == nil || name == "" {
		return nil, nil, nil, Id{}, ErrProgramImportUnavailable
	}
	host, ok := self.ImportHost.(ProgramImportRemovalHost)
	if !ok {
		return nil, nil, nil, Id{}, ErrProgramImportUnavailable
	}
	items, err := self.InstalledPacks(ctx, name)
	if err != nil {
		return nil, nil, nil, Id{}, err
	}
	ref := items[0].Reference
	if ref == nil || ref.Task != "build" || ref.Removed || ref.Snapshot == "" || CheckCanonicalActionDetail5(nil, ref.detail()) != nil {
		return nil, nil, nil, Id{}, ErrProgramImportChanged
	}
	version, err := self.importVersion(ctx, ref)
	if err != nil {
		return nil, nil, nil, Id{}, err
	}
	target, err := host.ImportTarget(ctx, ref)
	if err != nil {
		return nil, nil, nil, Id{}, err
	}
	id, err := ParseId(ref.Enclave)
	if err != nil || id == (Id{}) || id.String() != ref.Enclave || target == nil || target.EntryId == (Id{}) || version != nil && version.EntryId != target.EntryId || target.Subject == (Id{}) ||
		target.Enclave.GetIncarnation() == 0 || !bytes.Equal(target.Enclave.GetEnclaveId(), id.Bytes()) {
		return nil, nil, nil, Id{}, ErrProgramImportChanged
	}
	action, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionEnclaveDelete),
		Subject: target.Subject.Bytes(), Enclave: target.Enclave})
	if err != nil {
		return nil, nil, nil, Id{}, err
	}
	identity, err := ref.reviewIdentity()
	if err != nil {
		return nil, nil, nil, Id{}, err
	}
	raw, err := programCanonicalJson(struct {
		Version   Id            `json:"version"`
		Reference ProgramSha256 `json:"reference"`
		Action    []byte        `json:"action"`
	}{Version: target.EntryId, Reference: identity, Action: action.Bytes})
	if err != nil {
		return nil, nil, nil, Id{}, err
	}
	return &ProgramImportRemoval{Name: name, Commit: ref.Fields.Commit, Enclave: ref.Enclave, Digest: sha256.Sum256(raw),
		Line: importRemovalLine}, ref, action, target.EntryId, nil
}

// Show the person exactly which installation is affected before confirmation.
func (self *ProgramSettings) ReviewPackRemoval(ctx context.Context, name string) (*ProgramImportRemoval, error) {
	review, _, _, _, err := self.removal(ctx, name)
	return review, err
}

// Only an enrolled use of the exact reviewed action permits deletion.
func (self *ProgramSettings) RemovePack(ctx context.Context, name string, reviewed ProgramSha256, confirmed bool) error {
	if !confirmed {
		return ErrProgramConfirmationRequired
	}
	ctx, release, err := self.reserveImport(ctx, nil)
	if err != nil {
		return err
	}
	defer release()
	review, ref, action, entryId, err := self.removal(ctx, name)
	if err != nil {
		return err
	}
	if review.Digest != reviewed {
		return ErrProgramImportChanged
	}
	host, ok := self.ImportHost.(ProgramImportRemovalHost)
	if !ok {
		return ErrProgramImportUnavailable
	}
	expected := bytes.Clone(action.Bytes)
	called, deleted := false, false
	err = host.ApproveImportRemoval(ctx, entryId, action, func(approved *StoredCanonicalAction) error {
		if called || approved == nil || !bytes.Equal(approved.Bytes, expected) {
			return ErrProgramImportChanged
		}
		called = true
		verified, err := ParseStoredCanonicalAction(expected)
		if err != nil || !proto.Equal(verified.Action, approved.Action) {
			return ErrProgramImportChanged
		}
		version, err := self.importVersion(ctx, ref)
		if err != nil {
			return err
		}
		if version != nil && version.EntryId != entryId {
			return ErrProgramImportChanged
		}
		removed := ref.removal()
		if err := host.DeleteImport(ctx, entryId, ref, removed, verified); err != nil {
			return err
		}
		if version != nil {
			if err := self.importStore.replaceImport(ctx, version, &ProgramImportProgress{Phase: "removed", Reference: removed}); err != nil {
				return err
			}
		}
		deleted = true
		return nil
	})
	if err != nil {
		return err
	}
	if !deleted {
		return ErrProgramImportChanged
	}
	return nil
}
