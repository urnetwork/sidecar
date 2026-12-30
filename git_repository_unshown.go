//go:build !ios_extension && !sidecar_http

// The person's choice that their team isn't shown a repository, for as long as no directory holds its private marker
// (DESIGN §11.11, "A new repository"; decision 1487). A device whose SidecarDirectorySettings.AccessRequests is off has no
// directory to write a marker into, and may make the repository all the same: the choice is then a note in the person's
// vault, which no teammate reads, a file for each repository and nothing in it but its format.
//
//	written   before the repository is filed, and landed before that: whichever of the person's devices finds the
//	          repository in the network's state finds the note too
//	read      by MaintainRepos (directory_repo.go), of the holder and never of a cache, once a directory stands: it
//	          writes the private marker for a noted repository, and announces none while the notes can't be read
//	removed   when the person shows the repository to the team, and with the next note once the repository is deleted
//	          and can't be restored
//
// They lie under harness/, which no agent writes (harness_guard.go), in the releases that know nothing of them either.
// Not in ur-repositories.json: a device of an earlier release refuses that whole file for a field it doesn't know. And not
// in the repository's own meta, which everybody with access reads.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

const unshownRepoDirectory = harnessGuardVaultHarnessPrefix + "unshown-repos"

// What each note holds. Its name says the rest.
var unshownRepoContent = []byte(`{"format":1}`)

// The vault calls the notes go through: *EvsRepo, or a test's.
type unshownRepoVault interface {
	List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error)
	WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error)
}

// Gives the directory the repositories that the person chose not to show their team, read from their vault.
func init() {
	directoryUnshownRepos = func(ctx context.Context, sidecar *Sidecar) (map[Id]bool, error) {
		vault, err := sidecar.unshownRepoVault()
		if err != nil {
			return nil, err
		}
		return readUnshownRepos(ctx, vault)
	}
}

// The vault of the person whose device this is.
func (self *Sidecar) unshownRepoVault() (unshownRepoVault, error) {
	vault, err := (&goAppVault{sidecar: self}).repo()
	if err != nil {
		return nil, err
	}
	return vault, nil
}

// The vault file that says one repository isn't shown to the team.
func unshownRepoPath(repoId Id) string {
	return unshownRepoDirectory + "/" + hex.EncodeToString(repoId[:])
}

// The repositories with a note, as the vault's holder lists them now. A name that no release before this one writes is an
// error: what it means isn't known here.
func readUnshownRepos(ctx context.Context, vault unshownRepoVault) (map[Id]bool, error) {
	listing, err := vault.List(ctx, &EvsReadArgs{Path: unshownRepoDirectory, Fresh: true, NoWait: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return map[Id]bool{}, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if listing == nil || listing.Offline != nil || listing.Path != unshownRepoDirectory {
		return nil, ErrDirectoryUnshownUnread
	}
	noted := map[Id]bool{}
	for _, entry := range listing.Entries {
		repoId := Id{}
		if entry == nil || entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || len(entry.Name) != hex.EncodedLen(len(repoId)) {
			return nil, ErrDirectoryUnshownUnread
		}
		if _, err := hex.Decode(repoId[:], entry.Name); err != nil || unshownRepoPath(repoId) != unshownRepoDirectory+"/"+string(entry.Name) {
			return nil, ErrDirectoryUnshownUnread
		}
		noted[repoId] = true
	}
	return noted, ctx.Err()
}

// Writes the note of repoId, which stands in the vault once this answers nil. One that stands already is left alone.
func noteUnshownRepo(ctx context.Context, vault unshownRepoVault, repoId Id) error {
	absent := uint64(0)
	_, err := vault.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{
		{Path: unshownRepoPath(repoId), IfVersion: &absent, Content: bytes.NewReader(unshownRepoContent)},
	}})
	if goAppEvsMoved(err) {
		if noted, readErr := readUnshownRepos(ctx, vault); readErr == nil && noted[repoId] {
			return nil
		}
	}
	return err
}

// Removes the note of repoId, if there is one.
func dropUnshownRepo(ctx context.Context, vault unshownRepoVault, repoId Id) error {
	_, err := vault.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: unshownRepoPath(repoId), Remove: true}}})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	return err
}

// Notes repoId and then has create file it: without the note nothing is filed. A repository that isn't finished keeps
// its note, since the next try goes on with the same id. gone says which ones are deleted for good, whose notes go.
func createUnshownRepo(ctx context.Context, vault unshownRepoVault, repoId Id, gone func(repoId Id) bool, create func(ctx context.Context) error) error {
	if err := noteUnshownRepo(ctx, vault, repoId); err != nil {
		return fmt.Errorf("git: the note that the team isn't shown the repository: %w", err)
	}
	if err := create(ctx); err != nil {
		return err
	}
	// what stays behind here does no harm, and goes with a later one
	if noted, err := readUnshownRepos(ctx, vault); err == nil {
		for held := range noted {
			if gone(held) && dropUnshownRepo(ctx, vault, held) != nil {
				break
			}
		}
	}
	return nil
}

// Removes the note of a repository that the person shows to the team now. One that stays behind changes nothing: the
// repository has its item.
func (self *Sidecar) dropUnshownNote(ctx context.Context, repoId Id) {
	vault, err := self.unshownRepoVault()
	if err == nil {
		err = dropUnshownRepo(ctx, vault, repoId)
	}
	if err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[git]a note that a repository isn't shown stays: %s", err)
	}
}

// Whether the newest state holds repoId as deleted, past the time in which it can be restored. A repository that the state
// doesn't hold may be one that another device makes now.
func (self *Sidecar) repoGoneForGood(repoId Id) bool {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	row := state.Repo(repoId)
	if row == nil || aclRepoRowStands(row) {
		return false
	}
	deletion := row.GetDeletion()
	return deletion.GetNow() || deletion.GetDeletedTimeMs() != 0 && !DefaultAclAccessLogSettings().RepoRestoreWithinWindow(deletion.GetDeletedTimeMs(), self.clock.Now().UnixMilli())
}
