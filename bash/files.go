package bash

import (
	"context"
	"io"
	"io/fs"
	"time"
)

// The files a script sees. Every name is absolute, with slashes, and clean, as path.Clean leaves it. An error wraps
// fs.ErrNotExist, fs.ErrExist, fs.ErrPermission or one of this package's, so that a command can say what GNU's says.
type Files interface {
	// Opens a file with os.OpenFile's flags. A directory opens for reading and answers ErrIsDirectory on Read.
	Open(ctx context.Context, name string, flag int) (File, error)
	// What a name leads to, links followed.
	Stat(ctx context.Context, name string) (fs.FileInfo, error)
	// The name itself, a link unfollowed.
	Lstat(ctx context.Context, name string) (fs.FileInfo, error)
	// A folder's entries by name.
	ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error)
	Mkdir(ctx context.Context, name string) error
	// Takes away a file, a link or an empty folder.
	Remove(ctx context.Context, name string) error
	// Moves within one file system, over a file that is there. ErrCrossDevice between two, where a command copies instead.
	Rename(ctx context.Context, from string, to string) error
	Symlink(ctx context.Context, target string, name string) error
	Readlink(ctx context.Context, name string) (string, error)
	// Sets when a file changed. ErrUnsupported where the files keep their own times.
	SetTime(ctx context.Context, name string, changed time.Time) error
}

// What Sys answers of an entry that is there by its name and no part of the files around it, as the .git of a repository's
// folder is. ls shows it and a name reaches it. What goes through whole folders, grep -r, find, cp -r, du and tar, passes
// it by.
type Generated struct{}

func isGenerated(info fs.FileInfo) bool {
	_, ok := info.Sys().(Generated)
	return ok
}

// Files that keep what one command changed together, once it has ended, are also this. A removed folder is then one
// change and not one for each file.
type CommandFiles interface {
	Files
	// The files as one command sees them. save keeps its changes, or answers why it couldn't, with each file's name in an
	// fs.PathError.
	ForCommand() (files Files, save func(ctx context.Context) error)
}

// An open file. Close reports whether what was written is kept.
type File interface {
	io.Reader
	io.Writer
	io.Closer
}
