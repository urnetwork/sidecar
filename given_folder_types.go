// The folders of a phone that the person gave to their agents, as a Sidecar holds them on every leg
// (harness_given_folder.go has what is done with them).

package sidecar

import (
	"context"
	"io"
	"sync"
	"time"
)

// How a device keeps and uses the folders.
type GivenFolderSettings struct {
	// The most folders.
	FolderCount int
	// The largest file that an agent reads or writes there, and how many entries of a directory it is shown.
	FileByteCount int64
	EntryCount    int
	// How long the OS has for one act, which may load a file from a cloud first.
	Timeout time.Duration
	// How many files that runs made are kept in mind. Past it their changes ask the person again.
	MadeCount int
}

// The limits on a given folder unless a host changes them: how many folders, how large a file and a listing, and how long a call
// may take.
func DefaultGivenFolderSettings() *GivenFolderSettings {
	return &GivenFolderSettings{FolderCount: 32, FileByteCount: 32 * 1024 * 1024, EntryCount: 1000, Timeout: 2 * time.Minute, MadeCount: 1024}
}

// One folder that the person gave.
type GivenFolder struct {
	Id Id `json:"id"`
	// What the person knows it by, one name a folder, and whose it is where it isn't the phone's own: "iCloud Drive".
	Name  string `json:"name"`
	Place string `json:"place,omitempty"`
	// Whether agents may write there too.
	CanWrite bool `json:"can_write,omitempty"`
	// What opens it, the OS's own.
	Bookmark []byte `json:"bookmark"`
	GivenMs  int64  `json:"given_ms"`
}

// One file or folder in a directory of a given folder.
type GivenFolderEntry struct {
	Name       string
	Directory  bool
	ByteCount  int64
	ModifiedMs int64
}

// A folder as its bookmark finds it now.
type GivenFolderCheck struct {
	// what opens it from now on, empty for the same
	Bookmark []byte
	// its name now, "" where the OS doesn't say
	Name string
}

// The OS's side, which the app gives. Every path is one that givenFolderPathHolds takes, and "" is the folder itself. It
// follows no link out of the folder. Its errors are the ErrGivenFolder* that say what is wrong. Safe for concurrent use.
type GivenFolderAccess interface {
	// Whether the bookmark still opens its folder, and what changed about it since.
	Check(ctx context.Context, bookmark []byte) (*GivenFolderCheck, error)
	List(ctx context.Context, bookmark []byte, directory string) ([]*GivenFolderEntry, error)
	Open(ctx context.Context, bookmark []byte, name string) (io.ReadCloser, error)
	// Puts data at name whole or not at all, with the directories above it. Without replaces nothing may be there.
	Write(ctx context.Context, bookmark []byte, name string, data []byte, replaces bool) error
	Remove(ctx context.Context, bookmark []byte, name string) error
	// The person took the folder back: the app gives up the OS's right to it. Its files stay.
	Drop(bookmark []byte)
}

// A device's given folders: who opens them, and what runs made there.
type givenFolders struct {
	settings *GivenFolderSettings

	// one change of a file, or of the list, at a time
	changeLock sync.Mutex

	stateLock sync.Mutex
	access    GivenFolderAccess
	made      map[givenFolderMade]string
}

// A file that a run made.
type givenFolderMade struct {
	runId    Id
	folderId Id
	path     string
}
