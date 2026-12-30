package urbash

import (
	"context"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// The mailbox's name beside the other repositories. A repository a person called so is told apart by its id, as two of
// one name are.
const mailName = "mail"

// /evs: the network's repositories, and the mailbox among them as the files people know mail by.
type EvsRoot struct {
	evs  *EvsFiles
	mail *MailFiles
	// What a script's root and every repository but the mailbox go to: evs, or evs as one command sees it.
	files bash.Files
}

func NewEvsRoot(evs *EvsFiles, mail *MailFiles) *EvsRoot {
	evs.taken = mailName
	return &EvsRoot{evs: evs, mail: mail, files: evs}
}

var _ bash.CommandFiles = (*EvsRoot)(nil)

// The files a name is in, and its name there.
func (self *EvsRoot) part(name string) (bash.Files, string) {
	first, rest, _ := strings.Cut(strings.TrimPrefix(name, "/"), "/")
	if first == mailName {
		return self.mail, "/" + rest
	}
	return self.files, name
}

// Runs an act on the files a name is in, with an error under the name it has here.
func (self *EvsRoot) on(name string, act func(files bash.Files, inner string) error) error {
	files, inner := self.part(name)
	err := act(files, inner)
	if err != nil && files == bash.Files(self.mail) {
		return pathError("open", name, err)
	}
	return err
}

func (self *EvsRoot) Open(ctx context.Context, name string, flag int) (file bash.File, err error) {
	err = self.on(name, func(files bash.Files, inner string) (err error) {
		file, err = files.Open(ctx, inner, flag)
		return err
	})
	return file, err
}

func (self *EvsRoot) Stat(ctx context.Context, name string) (info fs.FileInfo, err error) {
	err = self.on(name, func(files bash.Files, inner string) (err error) {
		if info, err = files.Stat(ctx, inner); err == nil && inner == "/" {
			info = &bash.Info{EntryName: path.Base(name), FileMode: info.Mode(), Changed: info.ModTime()}
		}
		return err
	})
	return info, err
}

func (self *EvsRoot) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.Stat(ctx, name)
}

func (self *EvsRoot) ReadDir(ctx context.Context, name string) (entries []fs.DirEntry, err error) {
	err = self.on(name, func(files bash.Files, inner string) (err error) {
		entries, err = files.ReadDir(ctx, inner)
		return err
	})
	if err == nil && strings.Trim(name, "/") == "" {
		entries = byName(append(entries, fs.FileInfoToDirEntry(&bash.Info{EntryName: mailName, FileMode: fs.ModeDir | 0o555, Changed: self.mail.now()})))
	}
	return entries, err
}

func (self *EvsRoot) Mkdir(ctx context.Context, name string) error {
	return self.on(name, func(files bash.Files, inner string) error { return files.Mkdir(ctx, inner) })
}

func (self *EvsRoot) Remove(ctx context.Context, name string) error {
	return self.on(name, func(files bash.Files, inner string) error { return files.Remove(ctx, inner) })
}

func (self *EvsRoot) Rename(ctx context.Context, from string, to string) error {
	files, inner := self.part(from)
	target, innerTarget := self.part(to)
	switch {
	case files == bash.Files(self.mail):
		return pathError("rename", from, errMailReadOnly)
	case target != files:
		return pathError("rename", to, errMailReadOnly)
	}
	return files.Rename(ctx, inner, innerTarget)
}

func (self *EvsRoot) Symlink(ctx context.Context, target string, name string) error {
	return self.on(name, func(files bash.Files, inner string) error { return files.Symlink(ctx, target, inner) })
}

func (self *EvsRoot) Readlink(ctx context.Context, name string) (target string, err error) {
	err = self.on(name, func(files bash.Files, inner string) (err error) {
		target, err = files.Readlink(ctx, inner)
		return err
	})
	return target, err
}

func (self *EvsRoot) Reason(ctx context.Context, name string) error {
	files, inner := self.part(name)
	if part, ok := files.(bash.ReasonFiles); ok {
		return part.Reason(ctx, inner)
	}
	return nil
}

func (self *EvsRoot) SetTime(ctx context.Context, name string, changed time.Time) error {
	return self.on(name, func(files bash.Files, inner string) error { return files.SetTime(ctx, inner, changed) })
}

func (self *EvsRoot) ForCommand() (files bash.Files, save func(ctx context.Context) error) {
	seen, save := self.evs.ForCommand()
	return &EvsRoot{evs: self.evs, mail: self.mail, files: seen}, save
}
