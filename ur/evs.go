// Files in EVS, the person's own storage, which every device of theirs reads and only they can decrypt (§58.5, §58.8).
//
// A path is one of the Go app's own source folder, as notes/a.txt, or an evs path, which names a file of any repository of
// the network and which every tool of ur takes and writes alike:
//
//	/evs/family/visits.md           what each answer writes
//	/family/visits.md               the same, and so is evs/family/visits.md
//	ur://home/family/visits.md      an address, with the network's name or id
//	ur://family/visits.md           an address without it
//	/evs/id:<id>/visits.md          a repository's id stands wherever its name may
//
// The app outside reads it, and no part of this package does. evs/... without a / before it is the Go app's own folder of
// that name where it has one. The first use of a folder asks the person, whichever way it is named, and a repository that
// they don't let the Go app into answers fs.ErrNotExist, as one that isn't there.
//
// Open is the simple way to a file. ReadFile and WriteFile hold its version in the program's own hands.
//
// EVS keeps files and isn't a database. A write is one signed push on the version that was read, so two devices, or two
// goroutines, never overwrite each other unseen: the later one gets ErrConflict, reads again and decides. On Community a
// write waits on the device while the one that keeps the network's storage is away (Version.IsWaiting), and a read
// answers what this device kept.

package ur

import (
	"context"
	"io/fs"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// A version of a file: what a read gives, and what the next write is made on. The zero Version is a file that isn't
// there yet. It can be kept as text and read back later.
type Version string

// The write waits on this device until the network's storage can be reached. The next write can be made on it.
func (self Version) IsWaiting() bool {
	return strings.HasPrefix(string(self), "queued:")
}

// A folder of the person's files. The first use of it asks for the whole folder.
type Folder struct {
	path string
}

// The folder of that path, one of the Go app's own source folder or an evs path. Nothing is asked before it is used.
func OpenFolder(name string) *Folder {
	return &Folder{path: name}
}

// The folder of that path in a repository of the network, which its name or its id says.
func OpenRepoFolder(repo string, name string) *Folder {
	return OpenFolder("/evs/" + repo + "/" + strings.TrimPrefix(name, "/"))
}

// Reads a file: its bytes and its version. One that isn't there answers fs.ErrNotExist and the zero Version, on which
// WriteFile creates it.
func (self *Folder) ReadFile(ctx context.Context, name string) ([]byte, Version, error) {
	result := &wire.EvsVersionResult{}
	content, err := callHost(ctx, wire.AreaEvs, openEvs, wire.CallRead, name, self.request(name, ""), nil, result)
	if err != nil {
		return nil, "", err
	}
	return content, Version(result.Version), nil
}

// Writes a file on the version that was read, and answers the new one. ErrConflict where the file has another version by
// now; it is never merged and never tried again by itself.
func (self *Folder) WriteFile(ctx context.Context, name string, content []byte, version Version) (Version, error) {
	result := &wire.EvsVersionResult{}
	if _, err := callHost(ctx, wire.AreaEvs, openEvs, wire.CallWrite, name, self.request(name, version), content, result); err != nil {
		return "", err
	}
	return Version(result.Version), nil
}

// Removes a file on the version that was read.
func (self *Folder) Remove(ctx context.Context, name string, version Version) error {
	_, err := callHost(ctx, wire.AreaEvs, openEvs, wire.CallRemove, name, self.request(name, version), nil, nil)
	return err
}

// The files and folders in a folder below this one, "" for this one, by name.
func (self *Folder) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	result := &wire.EvsListResult{}
	if _, err := callHost(ctx, wire.AreaEvs, openEvs, wire.CallList, name, self.request(name, ""), nil, result); err != nil {
		return nil, err
	}
	entries := make([]fs.DirEntry, len(result.Entries))
	for i, entry := range result.Entries {
		entries[i] = &evsEntry{entry: entry}
	}
	return entries, nil
}

func (self *Folder) request(name string, version Version) *wire.EvsRequest {
	return &wire.EvsRequest{Folder: self.path, Path: name, Version: string(version)}
}

// One name in a folder. EVS lists names and kinds alone, so Info has no size.
type evsEntry struct {
	entry *wire.EvsEntry
}

func (self *evsEntry) Name() string       { return self.entry.Name }
func (self *evsEntry) IsDir() bool        { return self.entry.IsFolder }
func (self *evsEntry) Size() int64        { return 0 }
func (self *evsEntry) ModTime() time.Time { return time.Time{} }
func (self *evsEntry) Sys() any           { return nil }

func (self *evsEntry) Mode() fs.FileMode {
	if self.entry.IsFolder {
		return fs.ModeDir | 0o700
	}
	return 0o600
}

func (self *evsEntry) Type() fs.FileMode          { return self.Mode().Type() }
func (self *evsEntry) Info() (fs.FileInfo, error) { return self, nil }

// The four below take a path in the Go app's own source folder, or an evs path. The first folder of the path is what the
// person is asked for, "notes" for "notes/2026/may.txt" and /evs/family/2026 for "/evs/family/2026/may.txt", and a file
// that lies in no folder is asked for alone.

// See Folder.ReadFile.
func ReadFile(name string) ([]byte, Version, error) {
	return (&Folder{}).ReadFile(context.Background(), name)
}

// See Folder.WriteFile.
func WriteFile(name string, content []byte, version Version) (Version, error) {
	return (&Folder{}).WriteFile(context.Background(), name, content, version)
}

// See Folder.Remove.
func Remove(name string, version Version) error {
	return (&Folder{}).Remove(context.Background(), name, version)
}

// See Folder.ReadDir.
func ReadDir(name string) ([]fs.DirEntry, error) {
	return (&Folder{}).ReadDir(context.Background(), name)
}
