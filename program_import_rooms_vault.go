//go:build !ios_extension && !sidecar_http && !js

// Where an import's bytes stay between its starts: in the person's own vault, sealed as all of it is, written by the
// person's own device alone. An enclave of theirs reads its vault and writes nothing in it.
//
//	imports/<id>/snapshot.tar.zst   the installed container's changed files (§43.7)
//	imports/<id>/pack.tar.gz        the approved pack, which an update's review reads beside the next commit's (§43.16)
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// Where the vault keeps an import's snapshot.
func programImportSnapshotPath(enclaveId Id) string {
	return "imports/" + enclaveId.String() + "/snapshot.tar.zst"
}

// Where the vault keeps an import's pack.
func programImportPackPath(enclaveId Id) string {
	return "imports/" + enclaveId.String() + "/pack.tar.gz"
}

// The person's vault as the rooms use it.
type programImportVault interface {
	write(ctx context.Context, vaultId Id, path string, content io.Reader, size int64) error
	read(ctx context.Context, vaultId Id, path string, limit int64, out io.Writer) error
	// Removes paths, destroys their keys where this device administers the vault, and proves by a read of its own that
	// nothing answers there. Paths already gone are gone.
	erase(ctx context.Context, vaultId Id, paths ...string) error
}

// The device's own EVS client.
type programImportMemberVault struct {
	// The device's store client, nil while it has none.
	client func() *EvsClient
}

// The member's vault repo, refused while no client serves it.
func (self *programImportMemberVault) repo(vaultId Id) (*EvsRepo, error) {
	client := self.client()
	if client == nil || vaultId == (Id{}) {
		return nil, ErrProgramImportUnavailable
	}
	return client.Repo(vaultId), nil
}

// Writes a file of an import's, with no older version kept where the format lets that be said.
func (self *programImportMemberVault) write(ctx context.Context, vaultId Id, path string, content io.Reader, size int64) error {
	repo, err := self.repo(vaultId)
	if err != nil {
		return err
	}
	// with no versions kept, what a removal replaces is purged by evs, whichever device of the person's removes it
	versioning := EvsVersioningKeepSetting
	if repo.client.Format2Admitted() {
		versioning = EvsVersioningOff
	}
	result, err := repo.Write(ctx, &EvsWriteArgs{Path: path, Content: content, Size: size, Versioning: versioning})
	if err != nil {
		return err
	}
	if result == nil || result.Queued != nil {
		// kept on this device alone, where no enclave can read it
		return ErrProgramImportUnavailable
	}
	return nil
}

// Writes the file's newest version to out, up to limit bytes.
func (self *programImportMemberVault) read(ctx context.Context, vaultId Id, path string, limit int64, out io.Writer) error {
	repo, err := self.repo(vaultId)
	if err != nil {
		return err
	}
	_, err = repo.ReadHead(ctx, &EvsReadArgs{Path: path, Fresh: true, MaxByteCount: limit}, out)
	return err
}

// Removes the files; one that is gone already is no failure.
func (self *programImportMemberVault) erase(ctx context.Context, vaultId Id, paths ...string) error {
	repo, err := self.repo(vaultId)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if _, err := repo.Write(ctx, &EvsWriteArgs{Path: path, Remove: true}); err != nil && !errors.Is(err, ErrEvsPathAbsent) {
			return err
		}
	}
	administers, err := self.administers(repo)
	if err != nil {
		return err
	}
	if administers {
		keys, err := repo.SlotKeysOf(ctx, nil, paths)
		if err != nil {
			return err
		}
		if len(keys) != 0 {
			if _, err := repo.Erase(ctx, &EvsEraseArgs{ErasureId: NewId(), Keys: keys, Complete: true}); err != nil {
				return err
			}
		}
	}
	for _, path := range paths {
		if err := self.read(ctx, vaultId, path, 1, io.Discard); !errors.Is(err, ErrEvsPathAbsent) {
			return fmt.Errorf("%w: a removed import still answers", ErrProgramImportChanged)
		}
	}
	return nil
}

// Whether evs takes an ERASE of the vault from this device. Its administrator is the one device that filed it, often the
// person's phone, so another device of theirs that removes an import leaves the keys to the purge.
func (self *programImportMemberVault) administers(repo *EvsRepo) (bool, error) {
	state, err := repo.client.verifier.config()
	if err != nil {
		return false, err
	}
	row, sidecarId := state.Repo(repo.repoId), repo.client.args.Identity().SidecarId
	return row != nil && evsRepoAdmin(state, row, sidecarId) &&
		(!aclRepoKindOwnerBound(row.GetKind()) || evsDropOwnerDevice(state, row, sidecarId)), nil
}
