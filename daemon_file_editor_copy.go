//go:build (darwin || linux || windows) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Private temporary copies are created by the daemon and identified
// by a sealed device-bound lease. An untrusted path can never request
// an import. A live editor is left alone, including across daemon restarts.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The original version and content identify the correct merge basis.
// No draft id is reused when a crash interrupts a different editor.
type fileEditorLease struct {
	Id           Id
	Device       Id
	Vault        Id
	Process      int
	Directory    string
	DeviceNumber uint64
	Inode        uint64
	Target       string
	Link         *protocol.FileLink
	Base         []byte
	Initial      [sha256.Size]byte
}

// Install native handlers without pulling the host file system onto web.
func init() {
	fileMakeCopy = (*Sidecar).fileMakeCopy
	fileRecoverCopies = (*Sidecar).fileRecoverCopies
	fileProcessExited = fileLeaseExited
}

// Keep recovery metadata out of the temporary directory.
func (self *Sidecar) fileLeaseStore() (SidecarStore, error) {
	return self.LocalStore().Directory("file-editor-copies", "record")
}

// The original basename is used as a single directory entry.
func fileLeaseName(target string) (string, error) {
	name := path.Base(target)
	if !filepath.IsLocal(name) || name == "." || filepath.Base(name) != name || strings.ContainsAny(name, "\\:") {
		return "", ErrFileEditorReadOnly
	}
	return name, nil
}

// The terminal cannot select the directory, the process or the bytes.
func (self *Sidecar) fileMakeCopy(ctx context.Context, id string, pid int) (*FileEditorResult, error) {
	if pid <= 0 {
		return nil, ErrSidecarActRefused
	}
	editor, err := self.editor(id)
	if err != nil {
		return nil, err
	}
	session := editor.session
	if err := session.begin(); err != nil {
		return nil, err
	}
	defer session.end()
	if editor.store.checkpoint == nil || editor.external || session.conflict != nil {
		return nil, ErrFileEditorReadOnly
	}
	current, err := editor.store.read(ctx, session.base.path)
	if err != nil {
		return nil, err
	}
	if current.token == "" || current.token != session.base.token && session.mine == nil {
		return nil, ErrFileVersionChanged
	}
	original, ok := fileLinkIdentity(session.base.link)
	now, valid := fileLinkIdentity(current.link)
	if !ok || !valid || original != now {
		return nil, ErrFileVersionChanged
	}
	data := session.base.data
	if session.mine != nil {
		data = session.mine
	}
	if fileKindIsBinary(session.settings.kind(session.base.path, data)) || fileEditorDecode(data, session.settings).reason != "" {
		return nil, ErrFileEditorReadOnly
	}
	vault, err := self.personDrafts(session.settings)
	if err != nil {
		return nil, err
	}
	store, err := self.fileLeaseStore()
	if err != nil {
		return nil, err
	}
	name, err := fileLeaseName(session.base.path)
	if err != nil {
		return nil, err
	}
	dir, err := fileLeaseDirectory()
	if err != nil {
		return nil, err
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(dir)
		}
	}()
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	dev, ino, release, err := fileLeasePin(dir, info)
	if err != nil {
		return nil, err
	}
	defer release()
	if ino == 0 {
		return nil, ErrFileEditorReadOnly
	}
	lease := &fileEditorLease{Id: newFileIdentity(), Device: vault.device, Vault: vault.vault, Process: pid, Directory: dir, DeviceNumber: dev, Inode: ino, Target: session.base.path, Link: session.base.link, Base: session.base.data, Initial: sha256.Sum256(data)}
	key := hex.EncodeToString(lease.Id[:])
	marker, err := store.Create(key)
	if err != nil {
		return nil, err
	}
	defer marker.Close()
	if err := json.NewEncoder(marker).Encode(lease); err != nil {
		return nil, err
	}
	if err := marker.Commit(); err != nil {
		return nil, err
	}
	file := filepath.Join(dir, name)
	if err := fileLeaseWrite(file, data); err != nil {
		_ = store.Remove(key)
		return nil, err
	}
	complete = true
	return &FileEditorResult{Path: file, SessionId: id, State: "copy"}, nil
}

// The pinned directory and its single regular file are checked again
// immediately before any read. A changed copy becomes a separate draft.
func (self *Sidecar) recoverFileLease(ctx context.Context, lease *fileEditorLease, vault *filePersonDrafts) error {
	name, err := fileLeaseName(lease.Target)
	if err != nil {
		return err
	}
	if lease.Device != vault.device || lease.Vault != vault.vault || !fileLeaseExited(lease.Process) || lease.Inode == 0 || !strings.HasPrefix(filepath.Base(lease.Directory), "ur-open-") {
		return ErrFileEditorBusy
	}
	info, err := os.Lstat(lease.Directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dev, ino, release, err := fileLeasePin(lease.Directory, info)
	if err != nil {
		return err
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	if dev != lease.DeviceNumber || ino != lease.Inode {
		return ErrFileVersionChanged
	}
	root, err := os.OpenRoot(lease.Directory)
	if err != nil {
		return err
	}
	defer func() {
		if root != nil {
			_ = root.Close()
		}
	}()
	pinned, err := root.Stat(".")
	if err != nil || !os.SameFile(info, pinned) {
		return ErrFileVersionChanged
	}
	disk := &fileDiskTarget{root: root, settings: vault.settings, allowed: func(file string, create bool) bool { return !create && file == name }}
	data, held, err := disk.read(ctx, name)
	if err != nil {
		return err
	}
	if sha256.Sum256(data) != lease.Initial {
		// Recover to the person's private vault even while the original
		// host is absent. A recovered draft has no save authority, and
		// opening it later requires the same authorized file identity.
		if _, ok := fileLinkIdentity(lease.Link); !ok || fileEditorDecode(data, vault.settings).reason != "" {
			return ErrFileVersionChanged
		}
		local, err := vault.local()
		if err != nil {
			return err
		}
		base := &fileEditorVersion{path: lease.Target, link: lease.Link, token: fileVersionToken(lease.Link), data: lease.Base}
		checkpoint := &fileDraftCheckpoint{vault: local, clock: self.clock, id: lease.Id}
		if err := checkpoint.write(ctx, base, lease.Link, data, false); err != nil {
			existing, _, readErr := local.load(ctx, lease.Id)
			if readErr != nil {
				return err
			}
			body, decodeErr := fileDraftDecode(existing, lease.Id, lease.Link, lease.Target, vault.settings, self.clock.Now())
			if decodeErr != nil || !bytes.Equal(body.Edited, data) {
				return err
			}
			if err := local.file(ctx, lease.Id, lease.Target); err != nil {
				return err
			}
		}
	}
	current, err := root.Lstat(name)
	if err != nil || !os.SameFile(held, current) || held.Size() != current.Size() || !held.ModTime().Equal(current.ModTime()) {
		return ErrFileVersionChanged
	}
	if err := root.Remove(name); err != nil {
		return err
	}
	err = root.Close()
	root = nil
	if err != nil {
		return err
	}
	release()
	release = nil
	return os.Remove(lease.Directory)
}

// Complete the sealed read through its authenticated EOF before using
// any of the paths. Remove a lease only after recovery has succeeded.
func (self *Sidecar) fileRecoverCopies(ctx context.Context, vault *filePersonDrafts) {
	store, err := self.fileLeaseStore()
	if err != nil {
		return
	}
	entries, err := store.List("")
	if err != nil {
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		reader, err := store.Open(entry.Name)
		if err != nil {
			continue
		}
		decoder := json.NewDecoder(reader)
		decoder.DisallowUnknownFields()
		var lease fileEditorLease
		valid := decoder.Decode(&lease) == nil && decoder.Decode(new(any)) == io.EOF && lease.Id != (Id{}) && hex.EncodeToString(lease.Id[:]) == entry.Name
		_ = reader.Close()
		if valid && self.recoverFileLease(ctx, &lease, vault) == nil {
			_ = store.Remove(entry.Name)
		}
	}
}
