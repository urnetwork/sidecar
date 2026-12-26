//go:build !ios_extension && !sidecar_http && !js

// Where a network's stores are (DESIGN-COMPUTE §52.2) and when they are packed and pruned, on the legs whose instance has
// a disk; evs_git_directory_none.go answers the others.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The network's plaintext git repositories in its directory: a mount's hooks beside each (evs_local_mount.go).
const (
	evsLocalGitDirectory      = "git"
	evsLocalBareRepoExtension = ".git"
)

// <state>/net/<network_id>/git: where a network's bare repositories sit, beside its sealed directories, a mount's and
// the device's store of a repo being one.
func EvsGitDirectory(state string, networkId Id) string {
	return filepath.Join(state, filepath.FromSlash(networkDirectoryPath(networkId)), evsLocalGitDirectory)
}

// The directory the network's git repositories sit in under the instance's state, "" where its store is not the OS
// backend, as a test's memory store is not.
func (self *Sidecar) gitDirectory(networkId Id) string {
	directory := self.instance.stateDirectory()
	if directory == "" {
		return ""
	}
	return EvsGitDirectory(directory, networkId)
}

// <state>/workspaces: where agents' workspaces are, of every network of the instance (HarnessArgs.WorkspaceState). ""
// as for gitDirectory.
func (self *SidecarInstance) workspaceDirectory() string {
	directory := self.stateDirectory()
	if directory == "" {
		return ""
	}
	return filepath.Join(directory, "workspaces")
}

// <state> on the disk, "" where the instance's store is not the OS backend, as a test's memory store is not, and for
// no instance.
func (self *SidecarInstance) stateDirectory() string {
	if self == nil {
		return ""
	}
	backend, ok := self.backend.(*osStoreBackend)
	if !ok || !filepath.IsAbs(backend.directory) {
		return ""
	}
	return backend.directory
}

// <state>/tmp: this instance's own temporary files, whoever makes them, readable by its account alone. The instance empties
// it as it opens (SidecarStoreBackend.RemoveTemp). "" as for stateDirectory, for the system's temporary directory. A phone
// has to use this one: Android's own, /data/local/tmp, is no app's to write.
func (self *SidecarInstance) temporaryDirectory() string {
	if self == nil {
		return ""
	}
	if backend, ok := self.backend.(*osStoreBackend); ok && filepath.IsAbs(backend.tempDirectory) {
		return backend.tempDirectory
	}
	return ""
}

// The store of repoId on this device, by its path: "" where the client has no directory for one.
func (self *EvsClient) gitStoreDirectory(repoId Id) string {
	if self.args.GitDirectory == "" {
		return ""
	}
	return filepath.Join(self.args.GitDirectory, evsUrlId(repoId)+evsLocalBareRepoExtension)
}

// The store of a repository on an outside git host, by its address (git_host_remote.go): "" for none.
func (self *EvsClient) gitHostStoreDirectory(url string) string {
	settings := DefaultGitHostSettings()
	address, err := ParseGitHostAddress(url, DefaultGitHosts(), settings)
	if err != nil || self.args.GitDirectory == "" {
		return ""
	}
	return filepath.Join(self.args.GitDirectory, gitHostStoreName(address.Name())+evsLocalBareRepoExtension)
}

// The settings of the network's git repositories on this device.
func (self *EvsClient) gitSettings() *GitSettings {
	if self.args.Git == nil {
		return DefaultGitSettings()
	}
	return self.args.Git
}

// Takes what commands that died left in the network's stores, then looks at them each StoreUpkeepInterval until ctx
// ends.
func (self *EvsClient) runGitStores(ctx context.Context) {
	settings := self.gitSettings()
	if self.args.GitDirectory == "" || settings.StoreUpkeepInterval <= 0 {
		return
	}
	self.sweepGitStores(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(settings.StoreUpkeepInterval):
		}
		// a path may be in the error, so it is not said (I-13)
		if err := self.UpkeepGitStores(ctx); err != nil && ctx.Err() == nil {
			self.log.Warningf("[evs]a git store of this device was not packed or pruned; it is tried again")
		}
	}
}

// Takes what commands that died left half written in each of the network's stores, a mount's among them, however new it
// is (GitStore.sweep). A store with none is not opened. An outside repository's is emptied where its last worktree is
// gone. What fails is left to the store's next command or upkeep.
func (self *EvsClient) sweepGitStores(ctx context.Context) {
	entries, err := os.ReadDir(self.args.GitDirectory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		directory := filepath.Join(self.args.GitDirectory, entry.Name())
		if ctx.Err() != nil {
			return
		}
		if gitHostStoreEntry(entry) {
			leaveGitHostStore(ctx, directory, self.gitSettings())
		}
		packs, err := os.ReadDir(filepath.Join(directory, "objects", "pack"))
		if err != nil || !slices.ContainsFunc(packs, func(pack fs.DirEntry) bool { return strings.HasPrefix(pack.Name(), gitStoreTempPrefix) }) {
			continue
		}
		store, err := openGitStore(directory, self.gitSettings())
		if err != nil {
			continue
		}
		if release, locked, err := store.tryPackLock(); err == nil && locked {
			store.sweep()
			release()
		}
		store.Close()
	}
}

// Empties each outside repository's store whose last worktree is gone, as removed workspaces leave them. The stores'
// first look and each upkeep do the same.
func (self *EvsClient) leaveGitHostStores(ctx context.Context) {
	entries, err := os.ReadDir(self.args.GitDirectory)
	if self.args.GitDirectory == "" || err != nil {
		return
	}
	for _, entry := range entries {
		if ctx.Err() == nil && gitHostStoreEntry(entry) {
			leaveGitHostStore(ctx, filepath.Join(self.args.GitDirectory, entry.Name()), self.gitSettings())
		}
	}
}

// Whether an entry of the network's stores is an outside repository's.
func gitHostStoreEntry(entry fs.DirEntry) bool {
	return entry.IsDir() && strings.HasPrefix(entry.Name(), gitHostStorePrefix) && strings.HasSuffix(entry.Name(), evsLocalBareRepoExtension)
}

// Empties an outside repository's store where its last worktree is gone (GitStore.leaveHost). One a command holds now
// waits for the next look.
func leaveGitHostStore(ctx context.Context, directory string, settings *GitSettings) error {
	unwaited := *settings
	unwaited.StoreLockTimeout = 0
	store, err := openGitStore(directory, &unwaited)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.leaveHost(ctx); !errors.Is(err, ErrGitStoreBusy) {
		return err
	}
	return nil
}

// The packs in a bare repository's directory of at least byteCount bytes: 0 where byteCount is not positive.
func gitLargePackCount(directory string, byteCount int64) int {
	entries, err := os.ReadDir(filepath.Join(directory, "objects", "pack"))
	if err != nil || byteCount <= 0 {
		return 0
	}
	count := 0
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil && strings.HasSuffix(entry.Name(), ".pack") && byteCount <= info.Size() {
			count += 1
		}
	}
	return count
}

// The mount registry as the stores' upkeep asks it, nil on a leg or a device with none.
type gitStoreTier interface {
	gitStorePacker() GitStorePacker
	mountedAt(directory string) bool
}

// See gitStoreTier.
func (self *EvsClient) gitStoreTier() gitStoreTier {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tier, _ := self.localTier.(gitStoreTier)
	return tier
}

// The system git where the device has one, else nil, this process.
func gitStorePackerOf(tier gitStoreTier) GitStorePacker {
	if tier == nil {
		return nil
	}
	return tier.gitStorePacker()
}

// Packs and prunes what is due in each of the network's stores on this device but a mount's, whose sync engine does,
// with the system git where the device has one and in this process elsewhere. A store a command holds now waits for the
// next look. An outside repository's is emptied first where its last worktree is gone. One store's failure stops no
// other's. What they hold then counts against the device's cache cap.
func (self *EvsClient) UpkeepGitStores(ctx context.Context) error {
	if self.args.GitDirectory == "" {
		return nil
	}
	entries, err := os.ReadDir(self.args.GitDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	tier := self.gitStoreTier()
	packer := gitStorePackerOf(tier)
	settings := *self.gitSettings()
	settings.StoreLockTimeout = 0
	errs := []error{}
	byteCount := int64(0)
	for _, entry := range entries {
		directory := filepath.Join(self.args.GitDirectory, entry.Name())
		if !entry.IsDir() || !strings.HasSuffix(entry.Name(), evsLocalBareRepoExtension) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if gitHostStoreEntry(entry) {
			errs = append(errs, leaveGitHostStore(ctx, directory, &settings))
		}
		if tier == nil || !tier.mountedAt(directory) {
			errs = append(errs, func() error {
				store, err := openGitStore(directory, &settings)
				if err != nil {
					return err
				}
				defer store.Close()
				if _, err := store.upkeep(ctx, &gitStoreUpkeepArgs{packer: packer, prune: true}); err != nil && !errors.Is(err, ErrGitStoreBusy) {
					return err
				}
				return nil
			}())
		}
		held, err := gitDirectoryBytes(directory)
		byteCount += held
		errs = append(errs, err)
	}
	return errors.Join(append(errs, self.countGitStores(byteCount))...)
}

// The bytes of the files beneath directory, one gone meanwhile counting nothing.
func gitDirectoryBytes(directory string) (int64, error) {
	byteCount := int64(0)
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			var info fs.FileInfo
			if info, err = entry.Info(); err == nil {
				byteCount += info.Size()
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
	return byteCount, err
}
