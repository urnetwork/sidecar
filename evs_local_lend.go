//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A clone that stock git or jj made, borrowing its repo's packed store (DESIGN-COMPUTE §52.2, §52.3; R-JJ-1, Q-JJ-6):
// `ur mount add <dir>`, with --jj too, leaves the pushed history once on this disk, however many clones use it.
//
//	lend      the store knows the clone first, as one that stock git made (git_store.go's registration). Then the clone
//	          names the store in .git/objects/info/alternates, which stock git reads by itself, and the system git packs
//	          what only the clone has and drops the rest. A stop between leaves a clone that holds more than it needs
//	keep      stock git and jj keep what they may still read in files this program doesn't know, so no prune can prove
//	          what such a clone reaches: while one stands, the store takes nothing away (git_store_gc.go)
//	own copy  a clone that can't borrow keeps its history, and the mount works as before: a linked worktree, a shallow or
//	          a partial clone, one that borrows elsewhere, one this program may not write to
//	moved     the store knows a clone by its directory. One that the person moves is registered again by its next fetch or
//	          push through ur:// (FollowLentClone), or by ur mount add. One that does neither for StoreForgetAge is
//	          forgotten, and what nobody else reaches may go then
//	return    before a network's directory goes or moves, by a sign-out, an erase or a start over, each clone gets the
//	          store's objects back, by a hard link where it is on the same disk and as a copy elsewhere, and names the
//	          store no more. What it borrowed is pushed history alone, so where that fails another clone still has it
//
// The clone is the person's, under their own OS user, as the store is (Q-JJ-6). A plain `git clone ur://…` stays a full
// copy, since a remote helper can't change how git stores one.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Why a clone keeps its own copy of the history.
const (
	EvsKeepsOwnWorktree = "it is a linked worktree"
	EvsKeepsOwnShallow  = "it is a shallow clone"
	EvsKeepsOwnPartial  = "it is a partial clone"
	EvsKeepsOwnBorrows  = "it borrows from another repository already"
	EvsKeepsOwnFormat   = "it isn't a SHA-1 repository"
)

// What lending the store to a clone came to.
type EvsLending struct {
	// The clone reads its pushed history from the store.
	Lent bool
	// Why it doesn't, one of the texts above; empty where the directory holds no git repository yet.
	KeepsOwn string
}

// Lends the mount's store to the clone at directory: see the file header. Again is the same, with nothing left to do.
func (self *EvsLocalRepo) LendStore(ctx context.Context, directory string) (*EvsLending, error) {
	if !filepath.IsAbs(directory) {
		return nil, fmt.Errorf("%w: a clone by a relative path", errInvalidSettings)
	}
	gitDirectory := filepath.Join(directory, ".git")
	info, err := os.Lstat(gitDirectory)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return &EvsLending{}, nil
	case err != nil:
		return nil, gitPathlessError(err)
	case !info.IsDir():
		return &EvsLending{KeepsOwn: EvsKeepsOwnWorktree}, nil
	}
	settings := self.sync.client.gitSettings()
	line := gitAlternatesLine(path.Join(filepath.ToSlash(self.BareDir), "objects"))
	held, err := os.ReadFile(filepath.Join(gitDirectory, "objects", "info", "alternates"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, gitPathlessError(err)
	}
	if 0 < len(held) && string(held) != line {
		return &EvsLending{KeepsOwn: EvsKeepsOwnBorrows}, nil
	}
	if keepsOwn, err := self.keepsOwn(ctx, directory); keepsOwn != "" || err != nil {
		return &EvsLending{KeepsOwn: keepsOwn}, err
	}
	known, err := enrollLentClone(ctx, self.BareDir, directory, settings)
	if err != nil || known {
		return &EvsLending{Lent: err == nil}, err
	}
	// what the store lacks in a pack of the clone's own, what no ref reaches loose, and the packs they came from gone. git
	// reads the clone's index for it and asks core.fsmonitor what changed, a program of the clone's own config, which an
	// agent can write: the daemon runs none of it
	if _, err := self.git.Run(ctx, directory, "-c", "core.fsmonitor=false", "repack", "-A", "-d", "-l", "-q"); err != nil {
		return nil, err
	}
	return &EvsLending{Lent: true}, nil
}

// Registers the clone at directory with the store, then names the store in it, under the store's shared lock. True for
// one that stands so already.
func enrollLentClone(ctx context.Context, storeDirectory string, directory string, settings *GitSettings) (bool, error) {
	store, err := openGitStore(storeDirectory, settings)
	if err != nil {
		return false, err
	}
	defer store.Close()
	if err := store.lock(ctx, false); err != nil {
		return false, err
	}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(directory, nil)
	if err != nil {
		return false, gitPathlessError(err)
	}
	defer closeFileSystem()
	clone := &GitRepository{fileSystem: fileSystem, settings: settings}
	state, err := clone.readBorrowState()
	if err != nil {
		return false, err
	}
	if state == nil || state.Directory != directory {
		// a copy of a lent clone is another clone, and one that was moved can't be told from it
		state = &gitBorrowState{Version: gitBorrowStateVersion, Id: NewId().String(), Directory: directory}
	}
	id, err := ParseId(state.Id)
	if err != nil {
		return false, err
	}
	registered, err := store.registered(id)
	if err != nil {
		return false, err
	}
	line := gitAlternatesLine(path.Join(filepath.ToSlash(storeDirectory), "objects"))
	if registered {
		if held, err := gitReadFile(fileSystem, gitAlternatesName, settings.StateFileByteCount); err == nil && string(held) == line {
			return true, nil
		}
	}
	clone.borrow = &gitBorrow{state: state}
	if err := fileSystem.MkdirAll(gitUrDirectory, 0o755); err != nil {
		return false, err
	}
	if err := clone.writeBorrowState(); err != nil {
		return false, err
	}
	// known to the store before it reads anything there
	if err := store.register(id, &gitStoreWorktree{Directory: directory, Stock: true, SeenMs: store.clock.Now().UnixMilli()}, nil); err != nil {
		return false, err
	}
	if err := fileSystem.MkdirAll(gitObjectsDirectory+"/info", 0o755); err != nil {
		return false, err
	}
	return false, gitWriteFileAtomic(fileSystem, gitUrDirectory, gitAlternatesName, []byte(line), 0o644, true)
}

// Registers a clone with the store it borrows again where the store doesn't know it at its directory: after the person
// moved or copied it, or once it was away past StoreForgetAge. git-remote-ur asks at each fetch and push. Nothing for any
// other clone.
func FollowLentClone(ctx context.Context, gitDirectory string) error {
	gitDirectory, err := filepath.Abs(gitDirectory)
	if err != nil || filepath.Base(gitDirectory) != ".git" {
		return err
	}
	directory := filepath.Dir(gitDirectory)
	content, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(gitBorrowName)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return gitPathlessError(err)
	}
	state := &gitBorrowState{}
	if err := json.Unmarshal(content, state); err != nil {
		return nil
	}
	held, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(gitAlternatesName)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return gitPathlessError(err)
	}
	storeDirectory := filepath.Dir(filepath.FromSlash(strings.TrimSuffix(string(held), "\n")))
	if string(held) != gitAlternatesLine(path.Join(filepath.ToSlash(storeDirectory), "objects")) {
		return nil
	}
	registrations := filepath.Join(storeDirectory, "ur", "worktrees")
	if info, err := os.Lstat(registrations); err != nil || !info.IsDir() {
		// no store of ours
		return nil
	}
	if gitSameFile(filepath.Join(state.Directory, ".git"), gitDirectory) {
		if _, err := os.Lstat(filepath.Join(registrations, filepath.Base(state.Id))); err == nil {
			return nil
		}
		// forgotten while its disk was away; under the name the store knew it by
		directory = state.Directory
	}
	_, err = enrollLentClone(ctx, storeDirectory, directory, DefaultGitSettings())
	return err
}

// Why the repository at directory can't borrow, "" where it can.
func (self *EvsLocalRepo) keepsOwn(ctx context.Context, directory string) (string, error) {
	out, err := self.git.Run(ctx, directory, "rev-parse", "--show-object-format", "--is-shallow-repository")
	if err != nil {
		return "", err
	}
	answers := strings.Fields(string(out))
	switch {
	case len(answers) != 2 || answers[0] != "sha1":
		return EvsKeepsOwnFormat, nil
	case answers[1] != "false":
		return EvsKeepsOwnShallow, nil
	}
	_, err = self.git.Run(ctx, directory, "config", "--get-regexp", `^(extensions\.partialclone|remote\..*\.promisor)$`)
	if code, exited := EvsGitExitCode(err); exited && code == 1 {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return EvsKeepsOwnPartial, nil
}

// Gives each clone that stock git made, and that borrows a store under networkDirectory, the store's objects, before that
// directory goes or moves: see the file header's return row. One clone's failure stops no other's.
func returnLentGitStores(networkDirectory string) error {
	gitDirectory := filepath.Join(networkDirectory, evsLocalGitDirectory)
	entries, err := os.ReadDir(gitDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return gitPathlessError(err)
	}
	errs := []error{}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasSuffix(entry.Name(), evsLocalBareRepoExtension) {
			continue
		}
		storeDirectory := filepath.Join(gitDirectory, entry.Name())
		registrations, err := os.ReadDir(filepath.Join(storeDirectory, "ur", "worktrees"))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, gitPathlessError(err))
			}
			continue
		}
		for _, registration := range registrations {
			content, err := os.ReadFile(filepath.Join(storeDirectory, "ur", "worktrees", registration.Name()))
			worktree := &gitStoreWorktree{}
			if err != nil || json.Unmarshal(content, worktree) != nil || !worktree.Stock || !filepath.IsAbs(worktree.Directory) {
				continue
			}
			errs = append(errs, returnLentGitStore(storeDirectory, registration.Name(), worktree.Directory))
		}
	}
	return errors.Join(errs...)
}

// Gives the clone at directory, which the store knows by id, every object of the store it lacks. One that isn't there, or
// borrows no more, needs none.
func returnLentGitStore(storeDirectory string, id string, directory string) error {
	gitDirectory := filepath.Join(directory, ".git")
	stateName, alternatesName := filepath.Join(directory, filepath.FromSlash(gitBorrowName)), filepath.Join(directory, filepath.FromSlash(gitAlternatesName))
	content, err := os.ReadFile(stateName)
	state := &gitBorrowState{}
	if errors.Is(err, fs.ErrNotExist) || err == nil && (json.Unmarshal(content, state) != nil || state.Id != id) {
		return nil
	}
	if err != nil {
		return gitPathlessError(err)
	}
	held, err := os.ReadFile(alternatesName)
	if errors.Is(err, fs.ErrNotExist) || err == nil && string(held) != gitAlternatesLine(path.Join(filepath.ToSlash(storeDirectory), "objects")) {
		return nil
	}
	if err != nil {
		return gitPathlessError(err)
	}
	objects := filepath.Join(storeDirectory, "objects")
	directories, err := os.ReadDir(objects)
	if err != nil {
		return gitPathlessError(err)
	}
	for _, entry := range directories {
		// a pack, then its index, since git takes a pack for whole once its index stands; and the loose objects' directories
		suffixes := []string{""}
		if entry.Name() == "pack" {
			suffixes = []string{".pack", ".idx"}
		} else if len(entry.Name()) != 2 || !entry.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(objects, entry.Name()))
		if err != nil {
			return gitPathlessError(err)
		}
		if err := os.MkdirAll(filepath.Join(gitDirectory, "objects", entry.Name()), 0o755); err != nil {
			return gitPathlessError(err)
		}
		for _, suffix := range suffixes {
			for _, file := range files {
				if !file.Type().IsRegular() || !strings.HasSuffix(file.Name(), suffix) || strings.HasPrefix(file.Name(), "tmp_") {
					continue
				}
				name := filepath.Join(entry.Name(), file.Name())
				if err := linkOrCopyFile(filepath.Join(objects, name), filepath.Join(gitDirectory, "objects", name)); err != nil {
					return gitPathlessError(err)
				}
			}
		}
	}
	if err := os.Remove(alternatesName); err != nil {
		return gitPathlessError(err)
	}
	return gitPathlessError(os.Remove(stateName))
}

// Gives the file at from a second name, or a copy at it where a link can't be. One that is there stays: an object's name
// is its content's.
func linkOrCopyFile(from string, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return nil
	}
	if err := os.Link(from, to); err == nil || errors.Is(err, fs.ErrExist) {
		return nil
	}
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	// git's own names for a file half written, which its prune takes
	target, err := os.CreateTemp(filepath.Dir(to), "tmp_obj_")
	if err != nil {
		return err
	}
	_, err = io.Copy(target, source)
	if err = errors.Join(err, target.Chmod(0o444), target.Sync(), target.Close()); err == nil {
		err = os.Rename(target.Name(), to)
	}
	if err != nil {
		os.Remove(target.Name())
	}
	return err
}
