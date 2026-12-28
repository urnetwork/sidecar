//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// One directory is mounted for one repo. Whatever asks for the directory's repo by the directory alone, ur mount share and
// ur mount add without --repo, means the one that its person mounted there, so an agent can't put another in its place: its
// mount of a directory that another repo has is refused, and its mount of a repo that a person mounted leaves that mount's
// directory as it is. A person's own mount takes the directory over.

package sidecar

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// The directory is mounted for another repo, and no person asks.
var ErrEvsMountDirTaken = errors.New("this directory is mounted for another repo: only you can change that, with your own ur mount add")

// Whether two absolute paths name one directory, through a link or a file system that takes either case too.
func evsSameDir(a string, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	aInfo, err := os.Stat(a)
	if err != nil {
		return false
	}
	bInfo, err := os.Stat(b)
	return err == nil && os.SameFile(aInfo, bInfo)
}

// The mount that dir has, by any of the directory's names, nil for none: a person's before an agent's, then the one that is
// recorded with this very name.
func (self *EvsMounts) MountOf(dir string) *EvsLocalRepo {
	if !filepath.IsAbs(dir) {
		return nil
	}
	rank := func(mount *EvsLocalRepo) int {
		switch exact := filepath.Clean(mount.Dir) == filepath.Clean(dir); {
		case mount.Served() && exact:
			return 4
		case mount.Served():
			return 3
		case exact:
			return 2
		}
		return 1
	}
	var found *EvsLocalRepo
	for _, mount := range self.List() {
		if mount.Dir != "" && evsSameDir(mount.Dir, dir) && (found == nil || rank(found) < rank(mount)) {
			found = mount
		}
	}
	return found
}

// The directory that a mount of repoId for args is recorded with, and the other mounts that have it. A mount that names no
// directory leaves the one that the repo has. Called with mountLock held.
func (self *EvsMounts) dirWithLock(repoId Id, args *EvsMountArgs) (dir string, others []*EvsLocalRepo, err error) {
	if args.Dir == "" {
		if held, ok := self.Get(repoId); ok {
			return held.Dir, nil, nil
		}
		return "", nil, nil
	}
	dir = filepath.Clean(args.Dir)
	for _, mount := range self.List() {
		if mount.Dir == "" || mount.RepoId == repoId || !evsSameDir(mount.Dir, dir) {
			continue
		}
		if !args.Person {
			return "", nil, ErrEvsMountDirTaken
		}
		others = append(others, mount)
	}
	if held, ok := self.Get(repoId); ok && !args.Person && held.Served() {
		dir = held.Dir
	}
	return dir, others, nil
}

// Takes a mount's directory away, and with it the person's mark: the repo stays, as an implicit mount's does. Called with
// mountLock held.
func (self *EvsMounts) releaseDirWithLock(held *EvsLocalRepo) error {
	record := &evsMountRecord{AgentLabel: held.AgentLabel, HttpSecret: held.httpSecret}
	mount, err := self.localRepo(held.RepoId, record)
	if err != nil {
		return err
	}
	if err := self.keepRecord(held.RepoId, record); err != nil {
		return err
	}
	mount.locks, mount.sync, mount.receiver = held.locks, held.sync, held.receiver
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdMounts[held.RepoId] = mount
	return nil
}

// Keeps repoId's record, whole or not at all.
func (self *EvsMounts) keepRecord(repoId Id, record *evsMountRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := self.client.args.Store.Create(evsMountDirectory + repoId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}
