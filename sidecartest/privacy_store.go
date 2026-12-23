// CC5 (§22.7, from M2; owner decision 816): what a Community holder's keyless storage service fills with sealed
// objects alone, and what holds copies of them. That is each holder's <state>/store/<network_id>/ and each
// ur storage export directory, and from M8 an indexer enclave's whole persistent volume, which its provider's host
// reads, and each phone's OS backup of its island (owner decision 816's answers 12 and 16). AddDirectory and AddFs
// read such a tree at each scan, every file streamed through the scan's forms and views as any other item is, so
// CC1 to CC5 hold no canary and no testHookSecret key (I-1, I-2).
//
// A tree is read whole. Every regular file, hidden ones and the store's .tmp/ among them, is an item, and every name
// in the tree, file and directory alike, with each symbolic link's target, is one item more, since a name is where a
// path or a label would leak. A symbolic link is not followed, so what it points at is not read; it is a refused
// finding, as a file that cannot be opened is, and a tree that cannot be read is one too, so a scan never passes on
// what it did not read. A pipe, socket or device holds no stored bytes and is listed by name alone.
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// Reads the tree under dir at each scan as class: a holder's store (PrivacyClassStore), an export directory
// (PrivacyClassExport), an enclave's volume, or the directory holding its image (PrivacyClassVolume), or an OS
// backup's files (PrivacyClassBackup). dir need not exist yet, but must by the scan, or the scan refuses it. A class
// that names no capture point is a refused finding, and nothing is read for it.
func (self *PrivacyCapture) AddDirectory(class PrivacyClass, dir string) {
	self.AddFs(class, dir, os.DirFS(dir))
}

// As AddDirectory over fsys, a fake filesystem's view of a store say, its items named under name.
func (self *PrivacyCapture) AddFs(class PrivacyClass, name string, fsys fs.FS) {
	if !class.Valid() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ruleFindings = append(self.ruleFindings, &PrivacyFinding{
			Needle:     name,
			NeedleKind: privacyNeedleRefused,
			Class:      class,
			Source:     name,
			Form:       fmt.Sprintf("%q names no capture point, so the tree under %s was not read", class, name),
		})
		return
	}
	self.AddSource(func() []*PrivacyItem {
		return privacyTreeItems(class, name, fsys)
	})
}

// An item whose read fails with err: the scan's refused finding, naming what was not read.
func privacyUnreadItem(class PrivacyClass, source string, err error) *PrivacyItem {
	return &PrivacyItem{Class: class, Name: source, Open: func() (io.ReadCloser, error) {
		return nil, err
	}}
}

// The tree's items as they stand: each regular file, opened when the scan reads it, then one item of every name.
func privacyTreeItems(class PrivacyClass, name string, fsys fs.FS) []*PrivacyItem {
	items := []*PrivacyItem{}
	var names bytes.Buffer
	err := fs.WalkDir(fsys, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		source := name + " " + path
		if walkErr != nil {
			// the tree's top, or a directory it could not list: what is under it was not read
			items = append(items, privacyUnreadItem(class, source, fmt.Errorf("the tree could not be read there: %w", walkErr)))
			if entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path != "." {
			names.WriteString(path)
			names.WriteByte('\n')
		}
		mode := entry.Type()
		switch {
		case entry.IsDir():
		case mode&fs.ModeSymlink != 0:
			target, err := fs.ReadLink(fsys, path)
			if err != nil {
				items = append(items, privacyUnreadItem(class, source, fmt.Errorf("a symbolic link whose target could not be read: %w", err)))
				return nil
			}
			names.WriteString(target)
			names.WriteByte('\n')
			items = append(items, privacyUnreadItem(class, source, fmt.Errorf("a symbolic link to %s, which the scan does not follow, so what it points at was not read", target)))
		case mode.IsRegular():
			item := &PrivacyItem{Class: class, Name: source, Open: func() (io.ReadCloser, error) {
				return openPrivacyTreeFile(fsys, path)
			}}
			// only the scan's budget reads the size: a file that grows since is still read whole
			if info, err := entry.Info(); err == nil {
				item.openByteCount = info.Size()
			}
			items = append(items, item)
		default:
			// a pipe, socket or device: no stored bytes, and its name is read above
		}
		return nil
	})
	if err != nil {
		items = append(items, privacyUnreadItem(class, name, fmt.Errorf("the tree could not be walked: %w", err)))
	}
	return append(items, &PrivacyItem{Class: class, Name: "names under " + name, Body: names.Bytes()})
}

// The file at path, still a regular file: one that became a link or anything else since the walk is refused rather
// than read through.
func openPrivacyTreeFile(fsys fs.FS, path string) (io.ReadCloser, error) {
	linkInfo, err := fs.Lstat(fsys, path)
	if err != nil {
		return nil, err
	}
	if !linkInfo.Mode().IsRegular() {
		return nil, errors.New("no longer a regular file")
	}
	file, err := fsys.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New("no longer a regular file")
	}
	return file, nil
}
