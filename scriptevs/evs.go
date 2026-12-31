// Package scriptevs gives a script of package urbash the network's files (DESIGN-COMPUTE §61.2), over the calls of sidecar's
// script_files.go: those of the daemon for ur bash in a terminal, and those of the run itself for the Harness's shell, which
// this package is as well (shell.go).
package scriptevs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/urbash"
)

// The network's files.
type Evs struct {
	// The network by its name, "" for the only one.
	Network string
	// Makes one call by its method's name.
	Call func(ctx context.Context, method string, params any, result any) error
	// Makes a Git repository's folder a working copy.
	Copy func(ctx context.Context, repoId sidecar.Id) error
	// Tells the script's caller something, beside its output.
	Say func(text string)
	// Asks whether a script may replace or remove as many files as this. An error is a no.
	Ask func(ctx context.Context, count int) error
	// Looks at a save before it is made, and says why it isn't. Nil makes each.
	Look func(ctx context.Context, params *sidecar.ScriptSaveParams) *sidecar.ScriptRefusal

	stateLock sync.Mutex
	repos     []*sidecar.ScriptRepo
	// Who makes a repository that the caller misses, and which ones it was told of.
	maker sidecar.RepoMaker
	// The commands of a pipe run side by side.
	absentLock sync.Mutex
	absent     []string
}

// A Git repository that was refused a change twice, before and after its folder was to be a working copy.
var errUncopied = errors.New("this is a Git repository, and its working copy can't be opened now, so nothing was changed")

var (
	_ urbash.Evs          = (*Evs)(nil)
	_ urbash.AbsentTeller = (*Evs)(nil)
)

// See urbash.AbsentTeller. What the caller can do about it is said once for each name.
func (self *Evs) RepoAbsent(name string, repos []string) string {
	self.stateLock.Lock()
	maker := self.maker
	self.stateLock.Unlock()
	self.absentLock.Lock()
	defer self.absentLock.Unlock()
	if !slices.Contains(self.absent, name) {
		self.absent = append(self.absent, name)
		if note := sidecar.RepoAbsentNote(name, maker, false); note != "" {
			self.Say(note)
		}
	}
	return sidecar.RepoAbsentText(name, repos)
}

func (self *Evs) Confirm(ctx context.Context, count int) error {
	return self.Ask(ctx, count)
}

// A repo by the name it has under /evs, nil for none or for one of two.
func (self *Evs) Named(ctx context.Context, name string) *sidecar.ScriptRepo {
	if _, err := self.Repos(ctx); err != nil {
		return nil
	}
	var found *sidecar.ScriptRepo
	for _, repo := range self.known() {
		// a name with a / is shown with a - for it
		start, isOneOf := strings.CutPrefix(name, strings.ReplaceAll(repo.Name, "/", "-")+"~")
		repoId, err := sidecar.ParseToolId(name)
		if repo.Name != name && !(err == nil && repoId == repo.RepoId) && !(isOneOf && start != "" && strings.HasPrefix(repo.RepoId.String(), start)) {
			continue
		}
		if found != nil {
			return nil
		}
		found = repo
	}
	return found
}

func (self *Evs) known() []*sidecar.ScriptRepo {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.repos
}

func (self *Evs) keep(repos []*sidecar.ScriptRepo, maker sidecar.RepoMaker) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repos, self.maker = repos, maker
}

// Asks for the repositories again when they are next looked for, as a shell that stays open does for each command.
func (self *Evs) Forget() { self.keep(nil, "") }

func (self *Evs) Repos(ctx context.Context) ([]*urbash.Repo, error) {
	known := self.known()
	if known == nil {
		reply := &sidecar.ScriptReposReply{}
		if err := self.Call(ctx, sidecar.DaemonMethodScriptRepos, &sidecar.ScriptPlace{Network: self.Network}, reply); err != nil {
			return nil, err
		}
		known = reply.Repos
		self.keep(known, reply.Maker)
	}
	repos := []*urbash.Repo{}
	for _, repo := range known {
		repos = append(repos, &urbash.Repo{Id: repo.RepoId.String(), Name: repo.Name, Locked: repo.Locked, ReadOnly: repo.ReadOnly, Git: repo.Git})
	}
	return repos, nil
}

// What a refusal is to a file system.
func ErrorOf(refusal *sidecar.ScriptRefusal) error {
	if refusal == nil {
		return nil
	}
	var err error
	switch {
	case refusal.Kind == sidecar.ScriptAbsent:
		err = fs.ErrNotExist
	case refusal.Kind == sidecar.ScriptNotFolder:
		err = bash.ErrNotDirectory
	case refusal.Kind == sidecar.ScriptChanged:
		err = urbash.ErrChanged
	case refusal.Text != "":
		err = errors.New(refusal.Text)
	case refusal.Kind == sidecar.ScriptUncopied:
		err = errUncopied
	default:
		err = fs.ErrPermission
	}
	if refusal.Path != "" {
		return &fs.PathError{Op: "save", Path: refusal.Path, Err: err}
	}
	return err
}

func (self *Evs) place(place *urbash.Place) (sidecar.ScriptPlace, error) {
	repoId, err := sidecar.ParseId(place.Repo.Id)
	return sidecar.ScriptPlace{Network: self.Network, RepoId: repoId, Ref: place.Ref, Path: place.Path}, err
}

func versionOf(version *sidecar.ScriptVersion) *urbash.Version {
	if version == nil {
		return &urbash.Version{}
	}
	made := &urbash.Version{Number: version.Version, PushId: version.PushId.String(), ByteCount: version.ByteCount}
	if version.TimeMillis != 0 {
		made.Time = time.UnixMilli(version.TimeMillis)
	}
	return made
}

func (self *Evs) List(ctx context.Context, place *urbash.Place) ([]*urbash.Entry, error) {
	params, err := self.place(place)
	if err != nil {
		return nil, err
	}
	reply := &sidecar.ScriptListReply{}
	if err := self.Call(ctx, sidecar.DaemonMethodScriptList, &params, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return nil, ErrorOf(reply.Refusal)
	}
	entries := []*urbash.Entry{}
	for _, entry := range reply.Entries {
		entries = append(entries, &urbash.Entry{Name: entry.Name, Folder: entry.Folder, Generated: entry.Generated})
	}
	return entries, nil
}

func (self *Evs) Stat(ctx context.Context, place *urbash.Place, sized bool) (*urbash.Version, error) {
	params, err := self.place(place)
	if err != nil {
		return nil, err
	}
	reply := &sidecar.ScriptStatReply{}
	if err := self.Call(ctx, sidecar.DaemonMethodScriptStat, &sidecar.ScriptStatParams{ScriptPlace: params, Sized: sized}, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return nil, ErrorOf(reply.Refusal)
	}
	return versionOf(reply.Version), nil
}

func (self *Evs) ReadVersion(ctx context.Context, place *urbash.Place, version uint64, out io.Writer) error {
	read, err := self.read(ctx, place, version, out)
	if err == nil && read.Number != version {
		// a daemon that is older than this command gives the newest
		return fs.ErrNotExist
	}
	return err
}

func (self *Evs) Read(ctx context.Context, place *urbash.Place, out io.Writer) (*urbash.Version, error) {
	return self.read(ctx, place, 0, out)
}

func (self *Evs) read(ctx context.Context, place *urbash.Place, version uint64, out io.Writer) (*urbash.Version, error) {
	params, err := self.place(place)
	if err != nil {
		return nil, err
	}
	read := &sidecar.ScriptReadParams{ScriptPlace: params, Older: version}
	for {
		reply := &sidecar.ScriptReadReply{}
		if err := self.Call(ctx, sidecar.DaemonMethodScriptRead, read, reply); err != nil {
			return nil, err
		}
		if reply.Refusal != nil {
			return nil, ErrorOf(reply.Refusal)
		}
		if _, err := out.Write(reply.Content); err != nil {
			return nil, err
		}
		read.Offset += int64(len(reply.Content))
		if reply.Version == nil || reply.Version.ByteCount <= read.Offset || len(reply.Content) == 0 {
			return versionOf(reply.Version), nil
		}
		read.Version = reply.Version.Version
	}
}

func (self *Evs) Save(ctx context.Context, repo *urbash.Repo, changes []*urbash.Change) ([]*urbash.Version, error) {
	repoId, err := sidecar.ParseId(repo.Id)
	if err != nil {
		return nil, err
	}
	params := &sidecar.ScriptSaveParams{Network: self.Network, RepoId: repoId}
	for _, change := range changes {
		saved := &sidecar.ScriptChange{Path: change.Path, Content: change.Content, Remove: change.Remove, Folder: change.Folder}
		if change.Base != nil {
			saved.BaseVersion = change.Base.Number
			if saved.BasePushId, err = sidecar.ParseId(change.Base.PushId); err != nil {
				return nil, err
			}
		}
		params.Changes = append(params.Changes, saved)
	}
	if self.Look != nil {
		if refusal := self.Look(ctx, params); refusal != nil {
			return nil, ErrorOf(refusal)
		}
	}
	reply := &sidecar.ScriptSaveReply{}
	if err := self.Call(ctx, sidecar.DaemonMethodScriptSave, params, reply); err != nil {
		return nil, err
	}
	copied := reply.Refusal != nil && reply.Refusal.Kind == sidecar.ScriptUncopied
	if copied {
		// the first change in a git repo's folder makes it a working copy, and what the script read is what it holds
		if err := self.Copy(ctx, repoId); err != nil {
			return nil, err
		}
		for i, change := range changes {
			if change.Folder {
				continue
			}
			if err := self.baseInCopy(ctx, params.Changes[i], repo, change); err != nil {
				return nil, err
			}
		}
		reply = &sidecar.ScriptSaveReply{}
		if err := self.Call(ctx, sidecar.DaemonMethodScriptSave, params, reply); err != nil {
			return nil, err
		}
	}
	if reply.Refusal != nil {
		return nil, ErrorOf(reply.Refusal)
	}
	if copied || reply.Untold {
		self.Say(sidecar.ScriptUnpushedText("/evs/" + repo.Name))
	}
	versions := []*urbash.Version{}
	for _, version := range reply.Versions {
		versions = append(versions, versionOf(version))
	}
	return versions, nil
}

// Gives a change that was made on evs' version the one that a working copy just made has of the same file. The clone is
// of the newest version, so a file that someone changed since the script read it is refused as anywhere else.
func (self *Evs) baseInCopy(ctx context.Context, change *sidecar.ScriptChange, repo *urbash.Repo, made *urbash.Change) error {
	if made.Base != nil {
		newest, err := self.Stat(ctx, &urbash.Place{Repo: repo, Ref: "main", Path: made.Path}, false)
		if err != nil {
			return err
		}
		if newest.Number != made.Base.Number {
			return urbash.ErrChanged
		}
	}
	params, err := self.place(&urbash.Place{Repo: repo, Path: made.Path})
	if err != nil {
		return err
	}
	reply := &sidecar.ScriptStatReply{}
	if err := self.Call(ctx, sidecar.DaemonMethodScriptStat, &sidecar.ScriptStatParams{ScriptPlace: params}, reply); err != nil {
		return err
	}
	change.BaseVersion, change.BasePushId = 0, sidecar.Id{}
	if reply.Version != nil {
		if made.Base == nil {
			return urbash.ErrChanged
		}
		change.BaseVersion = reply.Version.Version
	}
	return nil
}
