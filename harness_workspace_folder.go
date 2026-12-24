//go:build !ios_extension && !sidecar_http && !js

// The folders agents' workspaces stand in, across a stop of the app or the daemon (DESIGN-COMPUTE §7.5, §24.7; owner
// decisions 1168, 1169): a session that is still open keeps its folder, and every other one an earlier process left
// goes, once what is in it is saved.
//
//	name    ur-harness-<16 hex digits> in the parent the Harness names. Nothing else there is ever touched
//	lock    <name>.lock beside it, locked before the folder is made and until the workspace is closed. The kernel lets
//	        go of it when the process dies, so a lock that can be taken says that nobody works in the folder. A process
//	        id would say less: another process gets it later
//	owner   whose open runs the folder stands among: the lock file names the installation, the network and the device in
//	        it, each by a hash (state_workspaces.go). A folder of another installation or another user on this computer is
//	        left alone, and so is one whose lock file doesn't read. Another network's own Harness looks after its folders
//	kept    a folder whose work couldn't be saved (thread_workspace.go), or that holds unsaved work as its run is gone,
//	        says so in the lock file and stays, whatever happened to the network: removed from it by another device, keys
//	        lost, started over, an account that ended (owner decision 1177). The person sees it under "Left open"
//	        (harness_kept.go), so the lock file also says when that was and which session left it
//	going   only an act the person confirmed on this device takes unsaved work with it: a sign-out or an erasure here,
//	        which stands in the installation's state before the first folder goes, and Delete of one folder. A folder that
//	        is to go says so in its lock file before anything of it is removed, so a start after a kill finishes with it,
//	        and doesn't open the run again that was being closed
//	order   a folder's lock is held before the registry is read for the last time, so a run registered and killed
//	        meanwhile is seen. A registry with a record that doesn't read takes nothing
//	links   neither the folder nor its lock file may be a link, and what is removed is removed without following one

package sidecar

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// How many names a new folder tries before its parent is given up: one that is taken is all but impossible.
const harnessFolderTryCount = 8

// What a lock file holds at most: more is none of ours.
const harnessFolderMarkByteCount = 16 * 1024

// What a kept folder's lock file says of its session at most: a name's bytes, and how many outside repositories.
const (
	harnessFolderNameByteCount = 256
	harnessFolderReadCount     = 32
)

// A folder that another workspace holds, in this process or another one.
var errHarnessFolderHeld = errors.New("the workspace folder is in use")

// A lock file's content.
type harnessFolderMark struct {
	Format int  `json:"format"`
	Kept   bool `json:"kept,omitempty"`
	Going  bool `json:"going,omitempty"`
	// When the folder was made, by the clock its files' times and its repositories' commits go by; 0 where that isn't
	// known.
	MadeMs int64 `json:"made_ms,omitempty"`
	// When it was kept, and the session that left it, nil where that isn't known.
	KeptMs  int64                 `json:"kept_ms,omitempty"`
	Session *harnessFolderSession `json:"session,omitempty"`
	harnessWorkspaceOwner
}

// The session that left a kept folder. An agent's name is in the commits it made there too, so it says nothing that
// the folder doesn't.
type harnessFolderSession struct {
	RunId   Id     `json:"run_id"`
	AgentId Id     `json:"agent_id"`
	Name    string `json:"name"`
	// Whether it had read anything untrusted, and the outside repositories it had opened: what the card of a later push
	// says of them.
	Tainted bool     `json:"tainted,omitempty"`
	Read    []string `json:"read,omitempty"`
}

// A folder's lock file, held.
type harnessFolderLock struct {
	path string
	file *os.File
	mark harnessFolderMark
}

// Writes the mark anew, on the disk before anything stands on it.
func (self *harnessFolderLock) write() error {
	content, err := json.Marshal(&self.mark)
	if err != nil {
		return err
	}
	if _, err := self.file.WriteAt(content, 0); err != nil {
		return err
	}
	if err := self.file.Truncate(int64(len(content))); err != nil {
		return err
	}
	return self.file.Sync()
}

// Reads the mark, which another process wrote.
func (self *harnessFolderLock) read() error {
	content, err := io.ReadAll(io.LimitReader(self.file, harnessFolderMarkByteCount+1))
	if err != nil {
		return err
	}
	if harnessFolderMarkByteCount < len(content) {
		return errors.New("a workspace folder's lock file is too large")
	}
	// a process that ended in write leaves the end of the longer mark before it behind the new one
	if err := json.NewDecoder(bytes.NewReader(content)).Decode(&self.mark); err != nil {
		return err
	}
	if self.mark.Format != 1 {
		return errors.New("a workspace folder's lock file is of another format")
	}
	return nil
}

// Marks the folder as one whose work couldn't be saved, at nowMs. session is nil where nobody knows whose it was. Nil
// where there is no lock.
func (self *harnessFolderLock) keep(session *harnessFolderSession, nowMs int64) error {
	if self == nil {
		return nil
	}
	if session != nil {
		held := *session
		held.Name = strings.ToValidUTF8(held.Name[:min(len(held.Name), harnessFolderNameByteCount)], "")
		held.Read = slices.Clone(held.Read[:min(len(held.Read), harnessFolderReadCount)])
		self.mark.Session = &held
	}
	if !self.mark.Kept {
		self.mark.KeptMs = nowMs
	}
	self.mark.Kept = true
	return self.write()
}

// Marks the folder as one that goes whatever is in it: its removal has begun. Nil where there is no lock.
func (self *harnessFolderLock) goes() error {
	if self == nil {
		return nil
	}
	self.mark.Going = true
	return self.write()
}

// Whose the folder is, the zero value where there is no lock.
func (self *harnessFolderLock) owner() harnessWorkspaceOwner {
	if self == nil {
		return harnessWorkspaceOwner{}
	}
	return self.mark.harnessWorkspaceOwner
}

// When the folder was made, in unix seconds, 0 where that isn't known.
func (self *harnessFolderLock) madeSeconds() int64 {
	if self == nil {
		return 0
	}
	return self.mark.MadeMs / 1000
}

// Lets go of the lock, the file staying for whoever takes the folder next.
func (self *harnessFolderLock) release() error {
	if self == nil {
		return nil
	}
	return self.file.Close()
}

// Lets go of the lock and removes its file, the folder being gone. A process that takes it between the two finds no
// folder.
func (self *harnessFolderLock) remove() error {
	if self == nil {
		return nil
	}
	if err := self.file.Close(); err != nil {
		return err
	}
	return os.Remove(self.path)
}

// Makes a folder in parent, its lock held.
func makeHarnessFolder(parent string, owner harnessWorkspaceOwner) (string, *harnessFolderLock, error) {
	// the device's own is made with the first workspace in it
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", nil, err
	}
	for range harnessFolderTryCount {
		random := make([]byte, harnessWorkspaceNameByteCount)
		cryptorand.Read(random)
		hostPath := filepath.Join(parent, harnessWorkspacePrefix+hex.EncodeToString(random))
		file, err := os.OpenFile(hostPath+harnessWorkspaceLockSuffix, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		lock := &harnessFolderLock{path: hostPath + harnessWorkspaceLockSuffix, file: file, mark: harnessFolderMark{Format: 1, harnessWorkspaceOwner: owner}}
		if info, err := file.Stat(); err == nil {
			lock.mark.MadeMs = info.ModTime().UnixMilli()
		}
		locked, err := gitLockFile(file, true)
		if err == nil && !locked {
			// a sweep holds it for this moment
			lock.remove()
			continue
		}
		// where nothing can be locked the folder stands without one, and no sweep there takes any
		if err == nil || errors.Is(err, errors.ErrUnsupported) {
			if err = lock.write(); err == nil {
				err = os.Mkdir(hostPath, 0o700)
			}
		}
		if err != nil {
			return "", nil, errors.Join(err, lock.remove())
		}
		return hostPath, lock, nil
	}
	return "", nil, fmt.Errorf("no free name for a workspace: %w", fs.ErrExist)
}

// Takes the lock of the folder of that name in parent: errHarnessFolderHeld while somebody works in it, fs.ErrNotExist
// where it has none of this user's. The mark isn't read yet.
func lockHarnessFolder(parent *os.Root, name string) (*harnessFolderLock, error) {
	if !harnessWorkspaceFolderName(name) {
		return nil, fs.ErrNotExist
	}
	lockName := name + harnessWorkspaceLockSuffix
	listed, err := parent.Lstat(lockName)
	if err != nil {
		return nil, err
	}
	if !listed.Mode().IsRegular() || !harnessFolderOurs(listed) {
		return nil, fs.ErrNotExist
	}
	file, err := parent.OpenFile(lockName, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	err = func() error {
		opened, err := file.Stat()
		if err != nil {
			return err
		}
		locked, err := gitLockFile(file, true)
		if err != nil {
			return err
		}
		if !locked {
			return errHarnessFolderHeld
		}
		// the file listed is the one opened, and whoever held it before did not remove it
		standing, err := parent.Lstat(lockName)
		if err != nil {
			return err
		}
		if !os.SameFile(listed, opened) || !os.SameFile(standing, opened) {
			return fs.ErrNotExist
		}
		return nil
	}()
	if err != nil {
		file.Close()
		return nil, err
	}
	return &harnessFolderLock{path: filepath.Join(parent.Name(), lockName), file: file}, nil
}

// The folder of that name in parent, its lock held: fs.ErrNotExist for anything but this user's own directory.
func statHarnessFolder(parent *os.Root, name string) (fs.FileInfo, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || !harnessFolderOurs(info) {
		return nil, fs.ErrNotExist
	}
	return info, nil
}

// What the lock file of that name's folder in parent says, read without the lock, which whoever works in the folder has.
func readHarnessFolderMark(parent *os.Root, name string) (*harnessFolderMark, error) {
	lockName := name + harnessWorkspaceLockSuffix
	info, err := parent.Lstat(lockName)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !harnessFolderOurs(info) {
		return nil, fs.ErrNotExist
	}
	file, err := parent.Open(lockName)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	lock := &harnessFolderLock{file: file}
	if err := lock.read(); err != nil {
		return nil, err
	}
	return &lock.mark, nil
}

// Takes a folder back whose name owner's sealed record holds, so whatever its lock file says, which is written anew but
// for when the folder was made. Its own root is answered open.
func takeHarnessFolder(parentPath string, name string, owner harnessWorkspaceOwner) (string, *harnessFolderLock, *os.Root, error) {
	return openHarnessFolder(parentPath, name, func(lock *harnessFolderLock) error {
		madeMs := int64(0)
		if lock.read() == nil {
			madeMs = lock.mark.MadeMs
		}
		lock.mark = harnessFolderMark{Format: 1, MadeMs: madeMs, harnessWorkspaceOwner: owner}
		return lock.write()
	})
}

// Opens the folder of that name, its lock held, once claim takes it by its lock file.
func openHarnessFolder(parentPath string, name string, claim func(lock *harnessFolderLock) error) (string, *harnessFolderLock, *os.Root, error) {
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return "", nil, nil, err
	}
	defer parent.Close()
	lock, err := lockHarnessFolder(parent, name)
	if err != nil {
		return "", nil, nil, err
	}
	root, err := func() (*os.Root, error) {
		listed, err := statHarnessFolder(parent, name)
		if err != nil {
			return nil, err
		}
		root, err := parent.OpenRoot(name)
		if err != nil {
			return nil, err
		}
		if opened, err := root.Stat("."); err != nil || !os.SameFile(listed, opened) {
			root.Close()
			return nil, errors.Join(fs.ErrNotExist, err)
		}
		if err := claim(lock); err != nil {
			root.Close()
			return nil, err
		}
		return root, nil
	}()
	if err != nil {
		lock.release()
		return "", nil, nil, err
	}
	return filepath.Join(parentPath, name), lock, root, nil
}
