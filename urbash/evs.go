// Package urbash runs `ur bash`: package bash's shell with EVS as its files, a folder for each repository under /evs
// (DESIGN-COMPUTE §61). What a script may reach is the Evs it is given: the daemon's for a terminal, the Harness's own
// for its agents. Each passes every read and write through the checks its tools pass, so that nothing is decided here.
//
//	evs.go         what a caller gives
//	evs_files.go   /evs as files
//	evs_change.go  what a script changed and hasn't saved, for one command and between buffer and sync
//	mail_files.go  the mailbox as files, /evs/mail
//	evs_root.go    /evs, the mailbox beside the other repositories
//	run.go         a script's run
package urbash

import (
	"context"
	"errors"
	"io"
	"time"
)

// A network's repositories as the caller may use them. Its errors wrap fs.ErrNotExist, fs.ErrPermission,
// bash.ErrNotDirectory, bash.ErrIsDirectory or ErrChanged where one of them is what happened. Safe for concurrent use.
type Evs interface {
	// Every repository the caller may know of. One it may not open is Locked.
	Repos(ctx context.Context) ([]*Repo, error)
	// A folder's children, "" for the repository's own.
	List(ctx context.Context, place *Place) ([]*Entry, error)
	// A file's newest version, with its size where that is wanted, or a folder's.
	Stat(ctx context.Context, place *Place, sized bool) (*Version, error)
	Read(ctx context.Context, place *Place, out io.Writer) (*Version, error)
	// The same of a version that may be an older one. One that never was is fs.ErrNotExist.
	ReadVersion(ctx context.Context, place *Place, version uint64, out io.Writer) error
	// Saves changes of one repository with one signed push, all of them or none, and answers each one's new version.
	Save(ctx context.Context, repo *Repo, changes []*Change) ([]*Version, error)
	// Asks the person whether a script may replace or remove so many files. Nil is a yes.
	Confirm(ctx context.Context, count int) error
}

// An Evs that knows its network's words for a repository that isn't there.
type AbsentTeller interface {
	// Why nothing can be made in a repository called name. repos is what those are called that something can be made in.
	RepoAbsent(name string, repos []string) string
}

// A change was made to a file after the script read it, so that nothing was saved over it.
var ErrChanged = errors.New("someone changed it since it was read, so it wasn't saved")

type Repo struct {
	Id   string
	Name string
	// Passwords, keys and the network's settings: known by name, and opened by nobody.
	Locked bool
	// Why nothing can be saved here, "" where it can.
	ReadOnly string
	// Git writes it: what a script changes is in this device's working copy, and nobody else's before git commits and
	// pushes it.
	Git bool
}

// A path in a repository's branch, "" for its default one.
type Place struct {
	Repo *Repo
	Ref  string
	Path string
}

type Entry struct {
	Name   string
	Folder bool
	// It is there by its name and no part of the repository's files, as .git is. What goes through a folder passes it by.
	Generated bool
}

type Version struct {
	Number uint64
	// The push that made it.
	PushId    string
	ByteCount int64
	Time      time.Time
}

type Change struct {
	Path    string
	Content []byte
	Remove  bool
	// With Remove, a folder: it is saved with the removal of all that is in it, or once it is empty. EVS keeps one whose
	// last file went, as a disk does.
	Folder bool
	// The version it was made on, nil for a file that wasn't there. Another one there now is ErrChanged.
	Base *Version

	// How often the script had saved the path when Base was read. Where it has since, that is what this one goes on.
	saveCount int
	// The open file whose content this is, nil for none.
	opened *openFile
}

// The limits of the files of a script. DefaultSettings gives a desktop's; a phone and a page pass smaller ones.
type Settings struct {
	// How many files a script may replace or remove before the person is asked.
	ReplaceCount int
	// The most a script's changes hold in memory before they are saved, in bytes, and in number.
	HoldByteCount int64
	HoldCount     int
	// How long a listing answers again without asking.
	ListingAge time.Duration
	// How many files' sizes a listing asks for at once.
	StatCount int
	// How many of an address's newest messages /evs/mail has, and how long a subject or a name is in its names.
	MessageCount int
	SlugLength   int
	// How long a shell that stays open goes by the messages it read, before a command reads them again.
	MailAge time.Duration
	// How much of a repository's id tells two of one name apart.
	IdLength int
}

// A desktop's limits.
func DefaultSettings() *Settings {
	return &Settings{
		ReplaceCount:  50,
		HoldByteCount: 64 * 1024 * 1024,
		HoldCount:     500,
		ListingAge:    time.Second,
		StatCount:     8,
		IdLength:      4,
		MessageCount:  10000,
		SlugLength:    60,
		MailAge:       time.Minute,
	}
}
