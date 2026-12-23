//go:build !ios_extension && !sidecar_http && !js

// Where a network's stores are (DESIGN-COMPUTE §52.2) and when they are packed and pruned, on the legs whose instance has
// a disk; git_store_directory_none.go answers the others.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
	if self.instance == nil {
		return ""
	}
	backend, ok := self.instance.backend.(*osStoreBackend)
	if !ok || !filepath.IsAbs(backend.directory) {
		return ""
	}
	return EvsGitDirectory(backend.directory, networkId)
}

// The store of repoId on this device, by its path: "" where the client has no directory for one.
func (self *EvsClient) gitStoreDirectory(repoId Id) string {
	if self.args.GitDirectory == "" {
		return ""
	}
	return filepath.Join(self.args.GitDirectory, evsUrlId(repoId)+evsLocalBareRepoExtension)
}

// The settings of the network's git repositories on this device.
func (self *EvsClient) gitSettings() *GitSettings {
	if self.args.Git == nil {
		return DefaultGitSettings()
	}
	return self.args.Git
}

// Looks at the network's stores each StoreUpkeepInterval until ctx ends.
func (self *EvsClient) runGitStores(ctx context.Context) {
	settings := self.gitSettings()
	if self.args.GitDirectory == "" || settings.StoreUpkeepInterval <= 0 {
		return
	}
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

// The mount registry as the stores' upkeep asks it, nil on a leg or a device with none.
type gitStoreTier interface {
	gitStorePacker() GitStorePacker
	mountedAt(directory string) bool
	holdMountAt(ctx context.Context, directory string) (func(), error)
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

// Takes the content an executed drop lists out of its repo's store on this device and out of every worktree registered
// with it (D-JJ-1's erase row). Nothing where the device keeps no store of the repo.
func (self *Sidecar) applyDropToGitStore(ctx context.Context, drop *SidecarExecutedDrop) error {
	networkId := self.enrolledNetworkId()
	if networkId == nil || len(drop.Versions) == 0 {
		return nil
	}
	directory := self.gitDirectory(*networkId)
	if directory == "" {
		return nil
	}
	directory = filepath.Join(directory, evsUrlId(drop.RepoId)+evsLocalBareRepoExtension)
	if _, err := os.Stat(filepath.Join(directory, "HEAD")); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var tier gitStoreTier
	if client := self.EvsClient(); client != nil {
		tier = client.gitStoreTier()
	}
	if tier != nil {
		release, err := tier.holdMountAt(ctx, directory)
		if err != nil {
			return err
		}
		defer release()
	}
	settings := self.settings.Git
	if settings == nil {
		settings = DefaultGitSettings()
	}
	store, err := openGitStore(directory, settings)
	if err != nil {
		return err
	}
	defer store.Close()
	_, err = store.erase(ctx, gitStorePackerOf(tier), func(ctx context.Context, content io.Reader) (bool, error) {
		sum := sha256.New()
		if _, err := io.Copy(sum, content); err != nil {
			return false, err
		}
		return drop.DroppedContent(ctx, [sha256.Size]byte(sum.Sum(nil)))
	})
	return err
}

// Packs and prunes what is due in each of the network's stores on this device but a mount's, whose sync engine does,
// with the system git where the device has one and in this process elsewhere. A store a command holds now waits for the
// next look. One store's failure stops no other's. What they hold then counts against the device's cache cap.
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
