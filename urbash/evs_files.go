package urbash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// A network's repositories as the files of a script, each a folder of the root by its name.
//
//	/<name>        its default branch as it is now
//	/<name>@<ref>  another branch or tag, which isn't listed
//	/id:<id>       the same repository by its id
//	/<name>~<id>   one of two that have one name, by the start of its id
//
// A file is saved when it is closed, and what one command changes is saved together once it ends (ForCommand). While it is
// open, and until it is saved, the whole script finds in it what was written so far, as on a disk, and commands that write
// to one file at the same time lose nothing of each other's. Between Buffer and Sync all of it is held, and the script
// sees its own changes. EVS takes no new empty folder: one that a script makes is there for the script, and stays once a
// file is in it.
//
// Safe for concurrent use.
type EvsFiles struct {
	*evsState
	// One command's changes until it ends, nil where each is saved at once.
	command *pending
}

// What a script's commands share.
type evsState struct {
	evs      Evs
	settings *Settings
	now      func() time.Time
	// A name of the root that isn't a repository's here, "" for none.
	taken string
	// Ends the script, once the person has to be asked or said no. ctx is that of the command that stops it.
	stop func(ctx context.Context, err error)

	stateLock sync.Mutex
	repos     []*Repo
	// Those of the command before, in a shell that stays open. One that is the same as then is the same *Repo.
	knownRepos []*Repo
	// Changes between Buffer and Sync, nil outside of them.
	buffer        *pending
	placeListings map[placeKey]*listing
	// How often listings were forgotten, after a save or at once. One that was asked for before isn't kept.
	forgetCount int
	// The files that are open to write.
	openFiles map[placeKey]*openFile
	// How often the script has changed each file.
	placeChangeCounts map[placeKey]int
	// The version each path was last read or saved at, and how often the script itself has saved it.
	placeVersions map[placeKey]*Version
	placeSaves    map[placeKey]*placeSave
	// The paths that are being saved, each until its channel is closed: two saves of one path wait for each other.
	placesSaving map[placeKey]chan struct{}
	// Folders the script made, which EVS has once a file is in them.
	madeFolders map[placeKey]bool
	// What to say of writes to files that were gone by then.
	lostTexts []string
	// How many files that were there the script has replaced or removed, and whether the person allowed many.
	replacedCount int
	confirmed     bool
}

type placeSave struct {
	count   int
	version *Version
}

type placeKey struct {
	repo *Repo
	ref  string
	path string
}

func (self *Place) key() placeKey { return placeKey{repo: self.Repo, ref: self.Ref, path: self.Path} }

// A folder as Evs listed it.
type listing struct {
	nameEntries map[string]*Entry
	err         error
	at          time.Time
}

// stop is called with the reason where the script may not go on.
func NewEvsFiles(evs Evs, settings *Settings, now func() time.Time, stop func(ctx context.Context, err error)) *EvsFiles {
	return &EvsFiles{evsState: &evsState{evs: evs, settings: settings, now: now, stop: stop,
		placeListings: map[placeKey]*listing{}, openFiles: map[placeKey]*openFile{}, placeChangeCounts: map[placeKey]int{}, placeVersions: map[placeKey]*Version{}, placeSaves: map[placeKey]*placeSave{}, placesSaving: map[placeKey]chan struct{}{}, madeFolders: map[placeKey]bool{}}}
}

var _ bash.CommandFiles = (*EvsFiles)(nil)

func pathError(operation string, name string, err error) error {
	if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
		err = inner.Err
	}
	return &fs.PathError{Op: operation, Path: name, Err: err}
}

// What a repository is called at the root: its name, and the start of its id where another has the same.
func (self *evsState) shownNames(ctx context.Context) (map[string]*Repo, error) {
	self.stateLock.Lock()
	repos := self.repos
	self.stateLock.Unlock()
	if repos == nil {
		found, err := self.evs.Repos(ctx)
		if err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		if self.repos == nil {
			// once, so that a repository is one *Repo for the whole script
			self.repos = append([]*Repo{}, found...)
			for i, repo := range self.repos {
				if at := slices.IndexFunc(self.knownRepos, func(known *Repo) bool { return *known == *repo }); 0 <= at {
					self.repos[i] = self.knownRepos[at]
				}
			}
		}
		repos = self.repos
		self.stateLock.Unlock()
	}
	// one that has a taken name is told apart as two of a name are
	nameCounts := map[string]int{self.taken: 1}
	for _, repo := range repos {
		nameCounts[repo.Name] += 1
	}
	shown := map[string]*Repo{}
	for _, repo := range repos {
		name := repo.Name
		if 1 < nameCounts[name] || name == "" || strings.Contains(name, "/") {
			// the shortest start of the id that no other of the name has
			length := min(self.settings.IdLength, len(repo.Id))
			for length < len(repo.Id) && slices.ContainsFunc(repos, func(other *Repo) bool {
				return other != repo && other.Name == repo.Name && strings.HasPrefix(other.Id, repo.Id[:length])
			}) {
				length += 1
			}
			name = strings.ReplaceAll(name, "/", "-") + "~" + repo.Id[:length]
		}
		shown[name] = repo
	}
	return shown, nil
}

// The place a name of the tree means. The root has no repository.
func (self *evsState) place(ctx context.Context, name string) (*Place, error) {
	first, rest, _ := strings.Cut(strings.Trim(name, "/"), "/")
	if first == "" {
		return &Place{}, nil
	}
	shown, err := self.shownNames(ctx)
	if err != nil {
		return nil, err
	}
	place := &Place{Repo: shown[first], Path: rest}
	if id, ok := strings.CutPrefix(first, "id:"); ok && place.Repo == nil {
		id, place.Ref, _ = strings.Cut(id, "@")
		for _, repo := range shown {
			if repo.Id == id {
				place.Repo = repo
			}
		}
	}
	if place.Repo == nil {
		// the last @, since a name may hold one
		if at := strings.LastIndexByte(first, '@'); 0 < at && at+1 < len(first) {
			place.Repo, place.Ref = shown[first[:at]], first[at+1:]
		}
	}
	if place.Repo == nil {
		same := []string{}
		for name := range shown {
			if strings.HasPrefix(name, first+"~") {
				same = append(same, name)
			}
		}
		if 0 < len(same) {
			slices.Sort(same)
			return nil, fmt.Errorf("there are %d of this name: %s", len(same), strings.Join(same, ", "))
		}
		return nil, fs.ErrNotExist
	}
	if place.Repo.Locked && place.Path != "" {
		return nil, fs.ErrPermission
	}
	return place, nil
}

// The changes that aren't saved, the newest first.
func (self *EvsFiles) layersWithLock() []*pending {
	layers := []*pending{}
	for _, layer := range []*pending{self.command, self.buffer} {
		if layer != nil {
			layers = append(layers, layer)
		}
	}
	return layers
}

// A change of a path that isn't saved yet, nil for none. Only the default branch can be changed.
func (self *EvsFiles) changed(place *Place) *Change {
	if place.Ref != "" {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, layer := range self.layersWithLock() {
		if change := layer.of(place.Repo, place.Path); change != nil {
			return change
		}
	}
	return nil
}

// A folder's children in EVS, asked for once in Settings.ListingAge.
func (self *evsState) list(ctx context.Context, place *Place) (*listing, error) {
	key := place.key()
	self.stateLock.Lock()
	kept := self.placeListings[key]
	self.stateLock.Unlock()
	if kept != nil && self.now().Sub(kept.at) < self.settings.ListingAge {
		return kept, kept.err
	}
	forgetCount := self.forgetCountNow()
	entries, err := self.evs.List(ctx, place)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, bash.ErrNotDirectory) {
		return nil, err
	}
	fresh := &listing{nameEntries: map[string]*Entry{}, err: err, at: self.now()}
	for _, entry := range entries {
		fresh.nameEntries[entry.Name] = entry
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.forgetCount == forgetCount {
		self.placeListings[key] = fresh
	}
	return fresh, err
}

func (self *evsState) forgetCountNow() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.forgetCount
}

type placeKind int

const (
	kindNone placeKind = iota
	kindFile
	kindFolder
)

// What stands at a place, the script's own changes over what EVS has.
func (self *EvsFiles) kind(ctx context.Context, place *Place) (placeKind, error) {
	if place.Repo == nil || place.Path == "" {
		return kindFolder, nil
	}
	if change := self.changed(place); self.opened(place) != nil || change != nil && !change.Remove {
		return kindFile, nil
	}
	if self.isMade(place) {
		return kindFolder, nil
	}
	folder, name := path.Split(place.Path)
	entries, err := self.list(ctx, &Place{Repo: place.Repo, Ref: place.Ref, Path: strings.TrimSuffix(folder, "/")})
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, bash.ErrNotDirectory) {
		return kindNone, nil
	}
	if err != nil {
		return kindNone, err
	}
	entry := entries.nameEntries[name]
	switch {
	case entry == nil:
		return kindNone, nil
	case self.changed(place) != nil:
		// it goes, as nothing else is changed there
		return kindNone, nil
	case entry.Folder:
		return kindFolder, nil
	}
	return kindFile, nil
}

// Whether a folder is there by the script's own doing.
func (self *EvsFiles) isMade(place *Place) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.madeFolders[place.key()] {
		return true
	}
	if place.Ref != "" {
		return false
	}
	return slices.ContainsFunc(self.layersWithLock(), func(layer *pending) bool { return layer.fills(place.Repo, place.Path) })
}

// Finds a name and what stands there.
func (self *EvsFiles) find(ctx context.Context, operation string, name string) (*Place, placeKind, error) {
	place, err := self.place(ctx, name)
	if err != nil {
		return nil, kindNone, pathError(operation, name, err)
	}
	kind, err := self.kind(ctx, place)
	if err != nil {
		return nil, kindNone, pathError(operation, name, err)
	}
	return place, kind, nil
}

// Finds a name that something is to be made at. Nothing is made beside the repositories, and in one that isn't there only
// once the person made it.
func (self *EvsFiles) findNew(ctx context.Context, operation string, name string) (*Place, placeKind, error) {
	place, kind, err := self.find(ctx, operation, name)
	if errors.Is(err, fs.ErrNotExist) {
		if strings.Contains(strings.Trim(name, "/"), "/") {
			err = pathError(operation, name, self.writable(&Place{}))
		} else {
			err = pathError(operation, name, fs.ErrPermission)
		}
	}
	return place, kind, err
}

func (self *EvsFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	place, kind, err := self.find(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	if kind == kindNone {
		return nil, pathError("stat", name, self.absent(ctx, place))
	}
	return self.info(ctx, place, kind, path.Base(name), nil), nil
}

// The files have no links.
func (self *EvsFiles) Lstat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.Stat(ctx, name)
}

// Why there is nothing at a place: something on its way may be a file, or a name be longer than a file's can be.
func (self *EvsFiles) absent(ctx context.Context, place *Place) error {
	if isTooLong(place.Path) {
		return bash.ErrNameTooLong
	}
	for folder := path.Dir(place.Path); folder != "."; folder = path.Dir(folder) {
		if kind, err := self.kind(ctx, &Place{Repo: place.Repo, Ref: place.Ref, Path: folder}); err == nil && kind == kindFile {
			return bash.ErrNotDirectory
		}
	}
	return fs.ErrNotExist
}

// Whether a path has a name that no disk takes.
func isTooLong(path string) bool {
	const nameByteCount = 255
	return slices.ContainsFunc(strings.Split(path, "/"), func(name string) bool { return nameByteCount < len(name) })
}

// Whether the folder is there that something is to be made in.
func (self *EvsFiles) checkParent(ctx context.Context, place *Place) error {
	folder := &Place{Repo: place.Repo, Path: path.Dir(place.Path)}
	if folder.Path == "." {
		folder.Path = ""
	}
	kind, err := self.kind(ctx, folder)
	if err == nil && kind != kindFolder {
		err = self.absent(ctx, place)
	}
	return err
}

// A file's info. Its size and time are asked for once somebody wants them, since looking around takes neither.
type evsInfo struct {
	name      string
	mode      fs.FileMode
	generated bool
	ask       func() *Version
	// How many names it has.
	count func() int
}

func (self *evsInfo) Name() string      { return self.name }
func (self *evsInfo) Mode() fs.FileMode { return self.mode }
func (self *evsInfo) IsDir() bool       { return self.mode.IsDir() }
func (self *evsInfo) Sys() any {
	if self.generated {
		return bash.Generated{}
	}
	return nil
}
func (self *evsInfo) FileNames() (names bash.FileNames, ok bool) {
	return bash.FileNames{Count: self.count()}, true
}
func (self *evsInfo) Size() int64        { return self.ask().ByteCount }
func (self *evsInfo) ModTime() time.Time { return self.ask().Time }

// siblings asks for the versions of all files of a listing at once, nil for a file alone.
func (self *EvsFiles) info(ctx context.Context, place *Place, kind placeKind, name string, siblings *versionLoader) fs.FileInfo {
	mode := fs.FileMode(0o644)
	if isGitPath(place.Path) {
		mode = 0o444
	}
	if place.Repo != nil && (place.Repo.ReadOnly != "" || place.Ref != "") {
		mode = 0o444
	}
	if kind == kindFolder {
		mode = fs.ModeDir | mode | mode>>2
	}
	if place.Repo != nil && place.Repo.Locked {
		mode = fs.ModeDir
	}
	if place.Repo == nil {
		// nothing is made beside the repositories
		mode = fs.ModeDir | 0o555
	}
	return &evsInfo{name: name, mode: mode, generated: place.Path == gitName, count: func() int { return self.nameCount(ctx, place, kind) }, ask: sync.OnceValue(func() *Version {
		if place.Repo == nil || place.Repo.Locked {
			return &Version{Time: self.now()}
		}
		if opened := self.opened(place); opened != nil {
			return &Version{ByteCount: self.sizeOf(opened), Time: self.now()}
		}
		if change := self.changed(place); change != nil {
			return &Version{ByteCount: int64(len(change.Content)), Time: self.now()}
		}
		if siblings != nil {
			if version := siblings.version(place.Path); version != nil {
				return version
			}
		}
		// a folder is as old as the last name that came into it or went
		version, err := self.version(ctx, place, kind != kindFolder)
		if err != nil || version == nil {
			// a listing goes on without what it couldn't learn, and what the script made is new
			return &Version{Time: self.now()}
		}
		return version
	})}
}

// How many names a file has, or a folder, whose every folder names it once more.
func (self *EvsFiles) nameCount(ctx context.Context, place *Place, kind placeKind) int {
	if kind != kindFolder {
		return 1
	}
	count, name := 2, "/"
	if place.Repo != nil {
		name = self.nameOf(ctx, place)
	}
	entries, err := self.ReadDir(ctx, name)
	if err != nil {
		return count
	}
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil && entry.IsDir() && !info.(*evsInfo).generated {
			count += 1
		}
	}
	return count
}

// Asks for the versions of all that is in a folder together, once the first is wanted.
type versionLoader struct {
	load func() map[string]*Version
}

func (self *versionLoader) version(path string) *Version { return self.load()[path] }

// folders says which of the places are, whose size nobody asks for.
func (self *EvsFiles) versionsOf(ctx context.Context, places []*Place, folders map[string]bool) *versionLoader {
	return &versionLoader{load: sync.OnceValue(func() map[string]*Version {
		pathVersions, resultLock := map[string]*Version{}, sync.Mutex{}
		waiting, group := make(chan *Place), sync.WaitGroup{}
		for range min(self.settings.StatCount, len(places)) {
			group.Go(func() {
				for place := range waiting {
					if version, err := self.version(ctx, place, !folders[place.Path]); err == nil && version != nil {
						resultLock.Lock()
						pathVersions[place.Path] = version
						resultLock.Unlock()
					}
				}
			})
		}
		for _, place := range places {
			waiting <- place
		}
		close(waiting)
		group.Wait()
		return pathVersions
	})}
}

// The version of a file in EVS, nil where there is none.
func (self *evsState) version(ctx context.Context, place *Place, sized bool) (*Version, error) {
	version, err := self.evs.Stat(ctx, place, sized)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return version, err
}

func (self *EvsFiles) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	place, kind, err := self.find(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	switch {
	case kind == kindNone:
		return nil, pathError("open", name, self.absent(ctx, place))
	case kind == kindFile:
		return nil, pathError("open", name, bash.ErrNotDirectory)
	case place.Repo == nil:
		shown, err := self.shownNames(ctx)
		if err != nil {
			return nil, pathError("open", name, err)
		}
		entries := []fs.DirEntry{}
		for name, repo := range shown {
			entries = append(entries, fs.FileInfoToDirEntry(self.info(ctx, &Place{Repo: repo}, kindFolder, name, nil)))
		}
		return byName(entries), nil
	case place.Repo.Locked:
		return nil, pathError("open", name, fs.ErrPermission)
	}
	nameKinds := map[string]placeKind{}
	listed, err := self.list(ctx, place)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, pathError("open", name, err)
	}
	if err == nil {
		for child, entry := range listed.nameEntries {
			nameKinds[child] = kindFile
			if entry.Folder {
				nameKinds[child] = kindFolder
			}
		}
	}
	self.overlay(place, nameKinds)
	entries, asked, folders := []fs.DirEntry{}, []*Place{}, map[string]bool{}
	loader := &versionLoader{}
	for child, kind := range nameKinds {
		one := &Place{Repo: place.Repo, Ref: place.Ref, Path: path.Join(place.Path, child)}
		if self.changed(one) == nil && self.opened(one) == nil && !isGitPath(one.Path) {
			asked, folders[one.Path] = append(asked, one), kind == kindFolder
		}
		entries = append(entries, fs.FileInfoToDirEntry(self.info(ctx, one, kind, child, loader)))
	}
	loader.load = self.versionsOf(ctx, asked, folders).load
	return byName(entries), nil
}

// Puts the script's own changes over a folder's children.
func (self *EvsFiles) overlay(place *Place, nameKinds map[string]placeKind) {
	below := place.Path + "/"
	if place.Path == "" {
		below = ""
	}
	child := func(path string) (name string, deeper bool, ok bool) {
		rest, ok := strings.CutPrefix(path, below)
		name, _, deeper = strings.Cut(rest, "/")
		return name, deeper, ok && name != ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if place.Ref == "" {
		layers := self.layersWithLock()
		slices.Reverse(layers)
		for _, layer := range layers {
			for path, change := range layer.repoChanges[place.Repo] {
				name, deeper, ok := child(path)
				switch {
				case !ok || change.Remove && deeper:
				case change.Remove:
					delete(nameKinds, name)
				case deeper:
					nameKinds[name] = kindFolder
				default:
					nameKinds[name] = kindFile
				}
			}
		}
	}
	for key := range self.madeFolders {
		if name, _, ok := child(key.path); ok && key.repo == place.Repo && key.ref == place.Ref {
			nameKinds[name] = kindFolder
		}
	}
	for key := range self.openFiles {
		if name, deeper, ok := child(key.path); ok && !deeper && key.repo == place.Repo && place.Ref == "" {
			nameKinds[name] = kindFile
		}
	}
}

func byName(entries []fs.DirEntry) []fs.DirEntry {
	slices.SortFunc(entries, func(a fs.DirEntry, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries
}

// Git's folder in every repository.
const gitName = ".git"

func isGitPath(path string) bool { return path == gitName || strings.HasPrefix(path, gitName+"/") }

// Why a place can't be changed, nil where it can.
func (self *EvsFiles) writable(place *Place) error {
	switch {
	case place.Repo == nil:
		return &bash.Refusal{Text: "a repository is made by the person, with ur repo create"}
	case place.Path == "" || place.Repo.Locked:
		return fs.ErrPermission
	case isTooLong(place.Path):
		return bash.ErrNameTooLong
	case place.Repo.ReadOnly != "":
		return &bash.Refusal{Text: place.Repo.ReadOnly}
	case place.Ref != "":
		return &bash.Refusal{Text: "only a repository's default branch can be changed here"}
	case isGitPath(place.Path):
		return &bash.Refusal{Text: "only git changes its own files"}
	}
	return nil
}

func (self *EvsFiles) Open(ctx context.Context, name string, flag int) (bash.File, error) {
	find := self.find
	if flag&os.O_CREATE != 0 {
		find = self.findNew
	}
	place, kind, err := find(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	writes := flag&(os.O_WRONLY|os.O_RDWR) != 0
	switch {
	case !writes && kind == kindNone:
		return nil, pathError("open", name, self.absent(ctx, place))
	case !writes && kind == kindFolder && place.Repo != nil && place.Repo.Locked:
		return nil, pathError("open", name, fs.ErrPermission)
	case !writes && kind == kindFolder:
		return &readFile{err: pathError("read", name, bash.ErrIsDirectory)}, nil
	case !writes:
		return self.read(ctx, place, name)
	case kind == kindFolder && place.Path == "":
		if place.Repo != nil && !place.Repo.Locked {
			return nil, pathError("open", name, bash.ErrIsDirectory)
		}
		return nil, pathError("open", name, self.writable(place))
	case kind == kindFolder:
		return nil, pathError("open", name, bash.ErrIsDirectory)
	}
	if err := self.writable(place); err != nil {
		return nil, pathError("open", name, err)
	}
	switch {
	case kind == kindNone && flag&os.O_CREATE == 0:
		return nil, pathError("open", name, fs.ErrNotExist)
	case kind == kindFile && flag&os.O_EXCL != 0:
		return nil, pathError("open", name, fs.ErrExist)
	case kind == kindNone:
		// as on a disk, a file's folder has to be there first
		if err := self.checkParent(ctx, place); err != nil {
			return nil, pathError("open", name, err)
		}
	}
	file := &writtenFile{ctx: ctx, files: self, name: name, appends: flag&os.O_APPEND != 0, reads: flag&os.O_RDWR != 0}
	if file.opened = self.joinOpened(place, flag); file.opened != nil {
		return file, nil
	}
	changeCount := self.changeCountOf(place)
	opened := &openFile{place: place, content: []byte{}, isChanged: kind == kindNone || flag&os.O_TRUNC != 0, useCount: 1}
	if flag&os.O_TRUNC == 0 && kind == kindFile {
		if opened.content, err = self.content(ctx, place); err != nil {
			return nil, pathError("open", name, err)
		}
	}
	if opened.base, opened.saveCount, err = self.baseOf(ctx, place); err != nil {
		return nil, pathError("open", name, err)
	}
	if !self.noteOpened(opened, changeCount) {
		// another command of the script opened or changed it meanwhile
		return self.Open(ctx, name, flag)
	}
	file.opened = opened
	return file, nil
}

// The version a change of a path is made on: the one the script read or saved last, or else the one that is there. And how
// often the script had saved the path by then.
func (self *evsState) baseOf(ctx context.Context, place *Place) (base *Version, saveCount int, err error) {
	known := func() (known bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if save := self.placeSaves[place.key()]; save != nil {
			saveCount = save.count
		}
		base, known = self.placeVersions[place.key()]
		return known
	}()
	if !known {
		base, err = self.version(ctx, place, false)
	}
	return base, saveCount, err
}

// Notes the version that was read of a path, unless the script saved the path since it had done so saveCount times.
func (self *evsState) noteVersion(place *Place, version *Version, saveCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if save := self.placeSaves[place.key()]; save == nil || save.count == saveCount {
		self.placeVersions[place.key()] = version
	}
}

func (self *evsState) saveCountOf(place *Place) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if save := self.placeSaves[place.key()]; save != nil {
		return save.count
	}
	return 0
}

// A whole file, up to what a script's changes may hold.
func (self *EvsFiles) content(ctx context.Context, place *Place) ([]byte, error) {
	if opened := self.opened(place); opened != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return bytes.Clone(opened.content), nil
	}
	if change := self.changed(place); change != nil {
		return bytes.Clone(change.Content), nil
	}
	held, saveCount := &heldContent{left: self.settings.HoldByteCount}, self.saveCountOf(place)
	version, err := self.evs.Read(ctx, place, held)
	if held.over {
		return nil, errTooLarge
	}
	if err != nil {
		return nil, err
	}
	self.noteVersion(place, version, saveCount)
	return held.Bytes(), nil
}

var errTooLarge = errors.New("too large to change here")

type heldContent struct {
	bytes.Buffer
	left int64
	over bool
}

func (self *heldContent) Write(data []byte) (int, error) {
	if self.left -= int64(len(data)); self.left < 0 {
		self.over = true
		return 0, errTooLarge
	}
	return self.Buffer.Write(data)
}

// A file open to read. Once the script has the same file open to write, it reads what is there now.
type readFile struct {
	io.Reader
	err  error
	stop func()

	// Nil for a file that no script writes.
	ctx    context.Context
	files  *EvsFiles
	place  *Place
	opened *openFile
	// How often the script had changed the file when this was opened, or went on.
	changeCount int
	// How far it was read.
	offset int
}

func (self *readFile) Read(buffer []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	if self.opened == nil && self.files != nil {
		self.opened = self.files.opened(self.place)
	}
	if self.opened == nil {
		count, err := self.Reader.Read(buffer)
		if self.offset += count; count == 0 && err == io.EOF && self.goesOn() {
			return self.Read(buffer)
		}
		return count, err
	}
	self.files.stateLock.Lock()
	defer self.files.stateLock.Unlock()
	if len(self.opened.content) <= self.offset {
		return 0, io.EOF
	}
	count := copy(buffer, self.opened.content[self.offset:])
	self.offset += count
	return count, nil
}

// Whether the script has made the file longer since, as a loop does that writes to what it reads.
func (self *readFile) goesOn() bool {
	if self.files == nil {
		return false
	}
	changeCount := self.files.changeCountOf(self.place)
	if changeCount == self.changeCount {
		return false
	}
	self.changeCount = changeCount
	content, err := self.files.content(self.ctx, self.place)
	if err != nil || len(content) <= self.offset {
		return false
	}
	self.Reader = bytes.NewReader(content[self.offset:])
	return true
}

func (self *readFile) Write([]byte) (int, error) { return 0, fs.ErrPermission }

func (self *readFile) Close() error {
	if self.stop != nil {
		self.stop()
	}
	return nil
}

// Opens a file to read as it comes, so that one of any size passes through.
func (self *EvsFiles) read(ctx context.Context, place *Place, name string) (bash.File, error) {
	made := &readFile{ctx: ctx, files: self, place: place, changeCount: self.changeCountOf(place)}
	if self.opened(place) != nil {
		return made, nil
	}
	if change := self.changed(place); change != nil {
		made.Reader = bytes.NewReader(change.Content)
		return made, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	reader, writer := io.Pipe()
	begun := &begunWriter{writer: writer, begun: make(chan struct{})}
	ended, saveCount := make(chan error, 1), self.saveCountOf(place)
	go func() {
		version, err := self.evs.Read(ctx, place, begun)
		if err == nil {
			self.noteVersion(place, version, saveCount)
		} else {
			err = pathError("read", name, err)
		}
		ended <- err
		if err == nil {
			err = io.EOF
		}
		writer.CloseWithError(err)
	}()
	stop := func() {
		cancel()
		reader.Close()
	}
	// a file that may not be read says so where it is opened
	select {
	case <-begun.begun:
	case err := <-ended:
		if err != nil {
			stop()
			return nil, err
		}
	case <-ctx.Done():
		stop()
		return nil, pathError("open", name, context.Cause(ctx))
	}
	made.Reader, made.stop = reader, stop
	return made, nil
}

// Tells when the first bytes come.
type begunWriter struct {
	writer io.Writer
	begun  chan struct{}
	once   sync.Once
}

func (self *begunWriter) Write(data []byte) (int, error) {
	self.once.Do(func() { close(self.begun) })
	return self.writer.Write(data)
}

// A file that the script has open to write, once or more. It is held here, and saved as each of those closes it. Guarded by
// the files' lock.
type openFile struct {
	place   *Place
	content []byte
	// The version it was opened at, nil for a file that wasn't there, and how often the script had saved it by then.
	base      *Version
	saveCount int
	// How many have it open, or wrote to it and aren't saved.
	useCount int
	// There is something to save.
	isChanged bool
	// It was removed since, or another file took its place, and what is still written to it is nobody's.
	isGone     bool
	isReplaced bool
	// Something was written to it since then.
	isLost bool
	// How many moves and removals took it off a name and aren't saved.
	nameChangeCount int
	// A command that wrote to it has closed it and left its text to those to save.
	isOwed bool
}

// A file of the default branch that is open to write, or was and isn't saved, nil for none.
func (self *evsState) opened(place *Place) *openFile {
	if place.Repo == nil || place.Ref != "" {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.openFiles[place.key()]
}

func (self *evsState) changeCountOf(place *Place) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.placeChangeCounts[place.key()]
}

func (self *evsState) sizeOf(opened *openFile) int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return int64(len(opened.content))
}

// Opens a file once more that is open to write already, or answers nil.
func (self *evsState) joinOpened(place *Place, flag int) *openFile {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	opened := self.openFiles[place.key()]
	if opened != nil {
		opened.useCount += 1
		if flag&os.O_TRUNC != 0 {
			opened.content, opened.isChanged = opened.content[:0], true
		}
	}
	return opened
}

// Takes in a file that was just opened, unless the script has it open or changed it since changeCount.
func (self *evsState) noteOpened(opened *openFile, changeCount int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := opened.place.key()
	if self.openFiles[key] != nil || self.placeChangeCounts[key] != changeCount {
		return false
	}
	self.openFiles[key] = opened
	return true
}

// Ends uses of open files. One that nobody uses is no longer known.
func (self *evsState) endUses(files ...*openFile) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.endUsesWithLock(files...)
}

func (self *evsState) endUsesWithLock(files ...*openFile) {
	for _, opened := range files {
		if opened.useCount -= 1; opened.useCount == 0 && !opened.isGone {
			delete(self.openFiles, opened.place.key())
		}
	}
}

// Takes a file off the names, as one that was removed while it was open, and answers how it stood, nil for one that wasn't
// open.
func (self *evsState) leaveOpened(place *Place) *nameChange {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	opened := self.openFiles[place.key()]
	if opened == nil {
		return nil
	}
	before := &fileBefore{opened: opened, place: opened.place, base: opened.base, saveCount: opened.saveCount}
	opened.isGone = true
	opened.nameChangeCount += 1
	delete(self.openFiles, place.key())
	return &nameChange{repo: place.Repo, filesBefore: []*fileBefore{before}}
}

// Takes a file along to where it is moved, as it was read. Whoever has it open to write goes on in it there, and it is open
// itself until it is saved, for whoever opens it meanwhile. One that it replaces is nobody's. The removal is that of its old
// name, and what is answered is how it stood there.
func (self *evsState) moveOpened(repo *Repo, removal *Change, moved *openFile) *fileBefore {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	from := &Place{Repo: repo, Path: removal.Path}
	key, opened := moved.place.key(), self.openFiles[from.key()]
	before := &fileBefore{opened: opened, place: from, base: removal.Base, saveCount: removal.saveCount}
	if opened == nil {
		opened = &openFile{content: bytes.Clone(moved.content)}
		before.opened = opened
	} else {
		before.base, before.saveCount = opened.base, opened.saveCount
	}
	if over := self.openFiles[key]; over != nil && over != opened {
		over.isGone, over.isReplaced = true, true
		over.nameChangeCount += 1
		before.over = over
	}
	delete(self.openFiles, from.key())
	opened.place, opened.base, opened.saveCount, opened.isChanged = moved.place, moved.base, moved.saveCount, true
	opened.useCount += 1
	opened.nameChangeCount += 1
	self.openFiles[key] = opened
	return before
}

// Ends what changes of a repository have to do with the open files, once they are saved or refused. Refused, each file is
// back under the name it had, as a disk leaves it when a move fails: whoever has it open goes on in it there and saves all
// of it.
func (self *evsState) endChangesWithLock(repo *Repo, changes *pending, isSaved bool) {
	ended := []*openFile{}
	changes.openFiles = slices.DeleteFunc(changes.openFiles, func(opened *openFile) bool {
		if opened.place.Repo != repo {
			return false
		}
		opened.isChanged = opened.isChanged || !isSaved
		ended = append(ended, opened)
		return true
	})
	self.endUsesWithLock(ended...)
	nameChanges := []*nameChange{}
	changes.nameChanges = slices.DeleteFunc(changes.nameChanges, func(change *nameChange) bool {
		if change.repo != repo {
			return false
		}
		nameChanges = append(nameChanges, change)
		return true
	})
	for _, change := range slices.Backward(nameChanges) {
		if !isSaved {
			for key, wasMade := range change.wereFoldersMade {
				if wasMade {
					self.madeFolders[key] = true
				} else {
					delete(self.madeFolders, key)
				}
			}
		}
		for _, before := range slices.Backward(change.filesBefore) {
			opened, over := before.opened, before.over
			opened.nameChangeCount -= 1
			if over != nil {
				over.nameChangeCount -= 1
			}
			if isSaved {
				opened.isOwed = opened.isOwed && 0 < opened.nameChangeCount
				continue
			}
			if key := opened.place.key(); self.openFiles[key] == opened {
				delete(self.openFiles, key)
			}
			opened.place, opened.base, opened.saveCount = before.place, before.base, before.saveCount
			self.standAgainWithLock(changes, opened)
			if over != nil {
				self.standAgainWithLock(changes, over)
			}
		}
	}
}

// Puts an open file back under its name after a move or a removal that was refused. One that everybody has closed is owed
// to its name, if a command left its text to that move. What a buffer held is refused with it.
func (self *evsState) standAgainWithLock(changes *pending, opened *openFile) {
	key := opened.place.key()
	if opened.useCount == 0 && (!opened.isOwed || changes.isBuffer) {
		return
	}
	if self.openFiles[key] != nil {
		// another one was begun there meanwhile
		opened.isGone, opened.isReplaced = true, true
		self.noteLostWithLock("/"+path.Join(opened.place.Repo.Name, opened.place.Path), opened)
		return
	}
	opened.isGone, opened.isReplaced, opened.isLost = false, false, false
	self.openFiles[key] = opened
	if opened.useCount == 0 {
		opened.useCount += 1
		changes.owedFiles = append(changes.owedFiles, opened)
	}
	opened.isOwed = false
}

// An open file's content as a change of the file under the name it has now.
func (self *openFile) change() *Change {
	return &Change{Path: self.place.Path, Content: bytes.Clone(self.content), Base: self.base, saveCount: self.saveCount, opened: self}
}

// One opening of a file to write.
type writtenFile struct {
	ctx     context.Context
	files   *EvsFiles
	opened  *openFile
	name    string
	appends bool
	reads   bool
	// Where it reads and writes next.
	offset int
	closed bool
}

func (self *writtenFile) Read(buffer []byte) (int, error) {
	if !self.reads {
		return 0, fs.ErrPermission
	}
	self.files.stateLock.Lock()
	defer self.files.stateLock.Unlock()
	if len(self.opened.content) <= self.offset {
		return 0, io.EOF
	}
	count := copy(buffer, self.opened.content[self.offset:])
	self.offset += count
	return count, nil
}

func (self *writtenFile) Write(data []byte) (int, error) {
	self.files.stateLock.Lock()
	defer self.files.stateLock.Unlock()
	opened := self.opened
	if self.appends {
		self.offset = len(opened.content)
	}
	end := self.offset + len(data)
	if self.files.settings.HoldByteCount < int64(end) {
		return 0, pathError("write", self.name, errTooLarge)
	}
	if begin := len(opened.content); begin < end {
		opened.content = slices.Grow(opened.content, end-begin)[:end]
		// where it was cut short meanwhile
		clear(opened.content[begin:])
	}
	copy(opened.content[self.offset:], data)
	self.offset, opened.isChanged = end, true
	opened.isLost = opened.isLost || opened.isGone && 0 < len(data)
	return len(data), nil
}

func (self *writtenFile) Close() error {
	if self.closed {
		return nil
	}
	self.closed = true
	ctx, opened := self.ctx, self.opened
	if context.Cause(ctx) == bash.ErrCommandEnded {
		// what the command wrote until then stands
		ctx = context.WithoutCancel(ctx)
	}
	if err := ctx.Err(); err != nil {
		// a stopped script leaves no half of a file
		self.files.endUses(opened)
		return pathError("close", self.name, err)
	}
	var repo *Repo
	change := func() *Change {
		self.files.stateLock.Lock()
		defer self.files.stateLock.Unlock()
		repo = opened.place.Repo
		if opened.isLost {
			self.files.noteLostWithLock(self.name, opened)
		}
		if opened.isGone || !opened.isChanged {
			// where it was only taken away and that is refused yet, it has this to save
			opened.isOwed = opened.isOwed || opened.isChanged && 0 < opened.nameChangeCount
			return nil
		}
		return opened.change()
	}()
	if change == nil {
		self.files.endUses(opened)
		return nil
	}
	return self.files.change(ctx, repo, nil, change)
}

// Keeps that a command wrote to a file that was gone by then. No disk has that either, and no command fails for it.
func (self *evsState) noteLostWithLock(name string, opened *openFile) {
	opened.isLost = false
	name = "/evs" + name
	if quoted := strconv.Quote(name); quoted != `"`+name+`"` {
		name = quoted
	}
	how := "removed"
	if opened.isReplaced {
		how = "replaced by another file"
	}
	if text := name + " was " + how + " while the script still wrote to it: what it wrote after that is lost"; !slices.Contains(self.lostTexts, text) {
		self.lostTexts = append(self.lostTexts, text)
	}
}

// What there is to say of writes that are lost, each once.
func (self *evsState) takeLostTexts() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	texts := self.lostTexts
	self.lostTexts = nil
	return texts
}

// Takes changes of a repository in: into the command's, or the buffer's, or saves them at once. A move and a removal say how
// the open files stood before, nil where none was open.
func (self *EvsFiles) change(ctx context.Context, repo *Repo, names *nameChange, changes ...*Change) error {
	self.stateLock.Lock()
	target := self.command
	if target == nil {
		target = self.buffer
	}
	alone := target == nil
	if alone {
		target = newPending()
	}
	if names != nil {
		target.nameChanges = append(target.nameChanges, names)
	}
	written := []*openFile{}
	for _, change := range changes {
		if target == self.buffer {
			self.bufferWithLock(repo, change)
		} else {
			target.add(repo, change)
		}
		self.placeChangeCounts[placeKey{repo: repo, path: change.Path}] += 1
		if change.opened != nil {
			written = append(written, change.opened)
		}
	}
	held := alone || target == self.command
	if held {
		target.openFiles = append(target.openFiles, written...)
	}
	over := self.settings.HoldByteCount < target.byteCount || self.settings.HoldCount < target.count
	self.stateLock.Unlock()
	if !held {
		// the whole script sees what is in the buffer
		self.endUses(written...)
	}
	switch {
	case alone:
		return self.save(ctx, target)
	case over && target == self.command:
		// a command that changes very much is saved in parts
		self.stateLock.Lock()
		self.command = newPending()
		self.stateLock.Unlock()
		return self.settle(ctx, target)
	case over:
		return errors.New("more changes than a buffer holds; sync more often")
	}
	return nil
}

// Puts a command's changes into the buffer, or saves them where there is none. Those of a command that was stopped are
// let go of.
func (self *EvsFiles) settle(ctx context.Context, changes *pending) error {
	isBuffered := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.buffer == nil || ctx.Err() != nil {
			return false
		}
		for repo := range changes.repoChanges {
			for _, change := range changes.changes(repo) {
				self.bufferWithLock(repo, change)
			}
		}
		self.buffer.nameChanges = append(self.buffer.nameChanges, changes.nameChanges...)
		return true
	}()
	if isBuffered {
		self.endUses(changes.openFiles...)
		return nil
	}
	return self.save(ctx, changes)
}

// Puts a change into the buffer, as the file is now and not as it was when the change was made: another command may have
// written to it since. The buffer has the file open until it is saved, so that whoever opens it meanwhile, sync's own time
// included, goes on with all that is in it.
func (self *evsState) bufferWithLock(repo *Repo, change *Change) {
	stands, elsewhere := self.freshenWithLock(repo, change)
	if elsewhere != nil {
		self.bufferWithLock(repo, elsewhere)
	}
	if !stands {
		return
	}
	before := self.buffer.of(repo, change.Path)
	if opened := change.opened; opened != nil && (before == nil || before.opened != opened) {
		opened.useCount += 1
		self.buffer.openFiles = append(self.buffer.openFiles, opened)
	}
	self.buffer.add(repo, change)
}

// Brings a change that is about to be saved to what the script has done since it was made: a file has all that was
// written to it, and goes on from the script's own last save of it. A file that another command took away, or moved
// elsewhere, has nothing to save here: that command saves it, or puts it back. Where a move was refused since, the file is
// elsewhere, under the name it had, and is saved there.
func (self *evsState) freshenWithLock(repo *Repo, change *Change) (stands bool, elsewhere *Change) {
	if opened := change.opened; opened != nil {
		if opened.isGone || opened.place.Path != change.Path {
			if 0 < opened.nameChangeCount {
				opened.isOwed = opened.isOwed || opened.isChanged
			} else if !opened.isGone && opened.isChanged {
				elsewhere = opened.change()
			}
			return false, elsewhere
		}
		change.Content, opened.isChanged = bytes.Clone(opened.content), false
	}
	self.rebaseWithLock(repo, change)
	return true, nil
}

// Puts a change on the script's own last save of its path, where that came after the change was begun.
func (self *evsState) rebaseWithLock(repo *Repo, change *Change) {
	if save := self.placeSaves[placeKey{repo: repo, path: change.Path}]; save != nil && change.saveCount < save.count {
		change.Base, change.saveCount = save.version, save.count
	}
}

// Waits until no other save has a path of these changes, which are then this one's until end is called.
func (self *evsState) beginSave(ctx context.Context, repo *Repo, changes *pending) (end func(), err error) {
	paths, done := changes.changes(repo), make(chan struct{})
	begin := func() (other chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, change := range paths {
			if other := self.placesSaving[placeKey{repo: repo, path: change.Path}]; other != nil {
				return other
			}
		}
		for _, change := range paths {
			self.placesSaving[placeKey{repo: repo, path: change.Path}] = done
		}
		return nil
	}
	for other := begin(); other != nil; other = begin() {
		select {
		case <-other:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, change := range paths {
			delete(self.placesSaving, placeKey{repo: repo, path: change.Path})
		}
		close(done)
	}, nil
}

// Saves changes, one push for each repository. What of one fails leaves the others saved, and its own files as they were.
func (self *evsState) save(ctx context.Context, changes *pending) error {
	err := self.saveRepos(ctx, changes)
	owed := newPending()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for repo := range changes.repoChanges {
			// those that no push was tried for
			self.endChangesWithLock(repo, changes, err == nil)
		}
		self.endUsesWithLock(changes.openFiles...)
		for _, opened := range changes.owedFiles {
			owed.add(opened.place.Repo, opened.change())
		}
		owed.openFiles = changes.owedFiles
	}()
	if len(owed.openFiles) == 0 || ctx.Err() != nil {
		self.endUses(owed.openFiles...)
		return err
	}
	return errors.Join(err, self.save(ctx, owed))
}

func (self *evsState) saveRepos(ctx context.Context, changes *pending) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	replaced := 0
	for repo := range changes.repoChanges {
		if repo.Git {
			// git has what was there
			continue
		}
		for _, change := range changes.saved(repo) {
			if change.Base != nil {
				replaced += 1
			}
		}
	}
	if err := self.allowReplacing(ctx, replaced); err != nil {
		return err
	}
	repos := changes.repos()
	if len(repos) == 0 {
		// nothing of the network's was changed, and there may be no network
		return nil
	}
	shown, err := self.shownNames(ctx)
	if err != nil {
		return err
	}
	repoNames := map[*Repo]string{}
	for name, repo := range shown {
		repoNames[repo] = name
	}
	errs := []error{}
	for _, repo := range repos {
		if err := self.saveRepo(ctx, repo, repoNames[repo], changes); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (self *evsState) saveRepo(ctx context.Context, repo *Repo, shown string, changes *pending) error {
	end, err := self.beginSave(ctx, repo, changes)
	if err != nil {
		return err
	}
	saved, isBegun := self.changesToSave(repo, changes)
	if !isBegun {
		end()
		return self.saveRepo(ctx, repo, shown, changes)
	}
	defer end()
	var versions []*Version
	if 0 < len(saved) {
		versions, err = self.evs.Save(ctx, repo, saved)
	}
	if err == nil {
		self.noteSaved(repo, saved, versions)
	}
	self.stateLock.Lock()
	self.endChangesWithLock(repo, changes, err == nil)
	self.stateLock.Unlock()
	if err != nil {
		return self.unsaved(repo, shown, saved, err)
	}
	return nil
}

// Brings changes whose paths are this save's own to what the script has done since. They are begun anew where one of them
// is a file that is back under another name.
func (self *evsState) changesToSave(repo *Repo, changes *pending) (saved []*Change, isBegun bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	isBegun = true
	for _, change := range changes.changes(repo) {
		stands, elsewhere := self.freshenWithLock(repo, change)
		if stands {
			continue
		}
		if change.isMoved && 1 < change.opened.nameChangeCount {
			// another command takes it on from here, and may be refused: it isn't left without any name until then
			change.Content = bytes.Clone(change.opened.content)
			self.rebaseWithLock(repo, change)
			continue
		}
		changes.drop(repo, change)
		if elsewhere != nil {
			changes.add(repo, elsewhere)
			isBegun = false
		}
	}
	return changes.saved(repo), isBegun
}

// Asks the person once a script has replaced or removed more files than it may by itself.
func (self *evsState) allowReplacing(ctx context.Context, count int) error {
	self.stateLock.Lock()
	self.replacedCount += count
	total := self.replacedCount
	asks := 0 < count && self.settings.ReplaceCount < total && !self.confirmed
	self.stateLock.Unlock()
	if !asks {
		return nil
	}
	if err := self.evs.Confirm(ctx, total); err != nil {
		// not saved, and the script ends here, so that it can't go on asking
		self.stop(ctx, err)
		return err
	}
	self.stateLock.Lock()
	self.confirmed = true
	self.stateLock.Unlock()
	return nil
}

// Why a push wasn't made, under the file it was refused for, or the only one there is.
func (self *evsState) unsaved(repo *Repo, shown string, changes []*Change, err error) error {
	name := "/" + shown
	if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
		return pathError("save", path.Join(name, inner.Path), inner.Err)
	}
	if len(changes) == 1 {
		return pathError("save", path.Join(name, changes[0].Path), err)
	}
	return pathError("save", name, fmt.Errorf("%w (none of its %d changes)", err, len(changes)))
}

func (self *evsState) noteSaved(repo *Repo, changes []*Change, versions []*Version) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgetCount += 1
	for i, change := range changes {
		key := placeKey{repo: repo, path: change.Path}
		save := self.placeSaves[key]
		if save == nil {
			save = &placeSave{}
			self.placeSaves[key] = save
		}
		if save.count, save.version = save.count+1, nil; !change.Remove && i < len(versions) {
			save.version = versions[i]
		}
		self.placeVersions[key] = save.version
		// the folders on its way are listed again
		for folder := change.Path; folder != ""; {
			if folder = path.Dir(folder); folder == "." {
				folder = ""
			}
			delete(self.placeListings, placeKey{repo: repo, path: folder})
		}
		delete(self.placeListings, key)
	}
}

func (self *EvsFiles) Mkdir(ctx context.Context, name string) error {
	place, kind, err := self.find(ctx, "mkdir", name)
	if errors.Is(err, fs.ErrNotExist) {
		return pathError("mkdir", name, self.writable(&Place{}))
	}
	if err != nil {
		return err
	}
	if kind != kindNone {
		return pathError("mkdir", name, fs.ErrExist)
	}
	if err := self.writable(place); err != nil {
		return pathError("mkdir", name, err)
	}
	if err := self.checkParent(ctx, place); err != nil {
		return pathError("mkdir", name, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.madeFolders[place.key()] = true
	for _, layer := range self.layersWithLock() {
		layer.keepFolder(place.Repo, place.Path)
	}
	return nil
}

func (self *EvsFiles) Remove(ctx context.Context, name string) error {
	place, kind, err := self.find(ctx, "remove", name)
	if err != nil {
		return err
	}
	if kind == kindNone {
		return pathError("remove", name, self.absent(ctx, place))
	}
	if err := self.writable(place); err != nil {
		if place.Repo != nil && place.Path == "" && !place.Repo.Locked {
			err = &bash.Refusal{Text: "a repository is removed by the person, with ur evs delete"}
		}
		return pathError("remove", name, err)
	}
	if kind == kindFolder {
		entries, err := self.ReadDir(ctx, name)
		if err != nil {
			return err
		}
		if 0 < len(entries) {
			return pathError("remove", name, bash.ErrNotEmpty)
		}
		changes, err := self.folderRemovals(ctx, place)
		if err != nil {
			return pathError("remove", name, err)
		}
		self.stateLock.Lock()
		delete(self.madeFolders, place.key())
		self.stateLock.Unlock()
		return self.change(ctx, place.Repo, nil, changes...)
	}
	base, saveCount, err := self.baseOf(ctx, place)
	if err != nil {
		return pathError("remove", name, err)
	}
	names := self.leaveOpened(place)
	self.keepFolder(place)
	return self.change(ctx, place.Repo, names, &Change{Path: place.Path, Remove: true, Base: base, saveCount: saveCount})
}

// The changes that take folders away, for those of them that EVS has.
func (self *EvsFiles) folderRemovals(ctx context.Context, places ...*Place) ([]*Change, error) {
	changes := []*Change{}
	for _, place := range places {
		folder, name := path.Split(place.Path)
		listed, err := self.list(ctx, &Place{Repo: place.Repo, Path: strings.TrimSuffix(folder, "/")})
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, bash.ErrNotDirectory) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if entry := listed.nameEntries[name]; entry != nil && entry.Folder {
			changes = append(changes, &Change{Path: place.Path, Remove: true, Folder: true})
		}
	}
	return changes, nil
}

// A folder whose last file goes is still there for the script, as on a disk.
func (self *evsState) keepFolder(place *Place) {
	folder := path.Dir(place.Path)
	if folder == "." {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.madeFolders[placeKey{repo: place.Repo, path: folder}] = true
}

// Moves within a repository: a file, or a folder with all below it, in one push.
func (self *EvsFiles) Rename(ctx context.Context, from string, to string) error {
	source, kind, err := self.find(ctx, "rename", from)
	if err != nil {
		return err
	}
	target, targetKind, err := self.findNew(ctx, "rename", to)
	if err != nil {
		return err
	}
	if kind == kindNone {
		return pathError("rename", from, self.absent(ctx, source))
	}
	if source.Repo != target.Repo {
		return pathError("rename", from, bash.ErrCrossDevice)
	}
	for name, place := range map[string]*Place{from: source, to: target} {
		if err := self.writable(place); err != nil {
			return pathError("rename", name, err)
		}
	}
	if targetKind == kindNone {
		if err := self.checkParent(ctx, target); err != nil {
			return pathError("rename", to, err)
		}
	}
	if kind == kindFile && targetKind == kindFolder {
		return pathError("rename", to, bash.ErrIsDirectory)
	}
	if kind == kindFolder && targetKind == kindFile {
		return pathError("rename", to, bash.ErrNotDirectory)
	}
	if kind == kindFolder && targetKind == kindFolder {
		if entries, err := self.ReadDir(ctx, to); err != nil || 0 < len(entries) {
			return pathError("rename", to, bash.ErrNotEmpty)
		}
	}
	paths, folders := []string{source.Path}, []*Place{}
	if kind == kindFolder {
		if paths, folders, err = self.below(ctx, source); err != nil {
			return pathError("rename", from, err)
		}
	}
	changes, err := self.folderRemovals(ctx, folders...)
	if err != nil {
		return pathError("rename", from, err)
	}
	byteCount, moves, removals := int64(0), []*openFile{}, []*Change{}
	for _, moved := range paths {
		place := &Place{Repo: source.Repo, Path: moved}
		content, err := self.content(ctx, place)
		if err != nil {
			return pathError("rename", from, err)
		}
		if byteCount += int64(len(content)); self.settings.HoldByteCount < byteCount {
			return pathError("rename", from, errTooLarge)
		}
		base, saveCount, err := self.baseOf(ctx, place)
		if err != nil {
			return pathError("rename", from, err)
		}
		reached := &Place{Repo: source.Repo, Path: target.Path + strings.TrimPrefix(moved, source.Path)}
		over, overCount, err := self.baseOf(ctx, reached)
		if err != nil {
			return pathError("rename", to, err)
		}
		moves = append(moves, &openFile{place: reached, content: content, base: over, saveCount: overCount})
		removals = append(removals, &Change{Path: moved, Remove: true, Base: base, saveCount: saveCount})
	}
	changes = append(changes, removals...)
	names := &nameChange{repo: source.Repo, wereFoldersMade: map[placeKey]bool{}}
	for i, removal := range removals {
		before := self.moveOpened(source.Repo, removal, moves[i])
		names.filesBefore = append(names.filesBefore, before)
		changes = append(changes, &Change{Path: moves[i].place.Path, Content: moves[i].content, Base: moves[i].base, saveCount: moves[i].saveCount, opened: before.opened, isMoved: true})
	}
	self.stateLock.Lock()
	for _, folder := range folders {
		reached := &Place{Repo: folder.Repo, Path: target.Path + strings.TrimPrefix(folder.Path, source.Path)}
		for _, key := range []placeKey{folder.key(), reached.key()} {
			names.wereFoldersMade[key] = self.madeFolders[key]
		}
		// those without a file are there for the script
		delete(self.madeFolders, folder.key())
		self.madeFolders[reached.key()] = true
		for _, layer := range self.layersWithLock() {
			layer.keepFolder(reached.Repo, reached.Path)
		}
	}
	self.stateLock.Unlock()
	self.keepFolder(source)
	return self.change(ctx, source.Repo, names, changes...)
}

// Every file below a folder, and the folder itself with every one below it.
func (self *EvsFiles) below(ctx context.Context, folder *Place) (paths []string, folders []*Place, err error) {
	entries, err := self.ReadDir(ctx, self.nameOf(ctx, folder))
	if err != nil {
		return nil, nil, err
	}
	folders = []*Place{folder}
	for _, entry := range entries {
		child := &Place{Repo: folder.Repo, Ref: folder.Ref, Path: path.Join(folder.Path, entry.Name())}
		if !entry.IsDir() {
			paths = append(paths, child.Path)
			continue
		}
		innerPaths, innerFolders, err := self.below(ctx, child)
		if err != nil {
			return nil, nil, err
		}
		paths, folders = append(paths, innerPaths...), append(folders, innerFolders...)
	}
	return paths, folders, nil
}

// A place's name in the tree, by its repository's id, which is always one's own.
func (self *evsState) nameOf(_ context.Context, place *Place) string {
	name := "/id:" + place.Repo.Id
	if place.Ref != "" {
		name += "@" + place.Ref
	}
	return path.Join(name, place.Path)
}

func (self *EvsFiles) Symlink(ctx context.Context, target string, name string) error {
	if _, _, err := self.findNew(ctx, "symlink", name); err != nil {
		return err
	}
	return pathError("symlink", name, bash.ErrUnsupported)
}

func (self *EvsFiles) Readlink(ctx context.Context, name string) (string, error) {
	if _, err := self.Stat(ctx, name); err != nil {
		return "", err
	}
	return "", pathError("readlink", name, fs.ErrInvalid)
}

// A file's time is when it was saved.
func (self *EvsFiles) SetTime(ctx context.Context, name string, changed time.Time) error {
	if _, err := self.Stat(ctx, name); err != nil {
		return err
	}
	return pathError("chtimes", name, bash.ErrUnsupported)
}

// The files as one command sees them, whose changes are saved together.
func (self *EvsFiles) ForCommand() (files bash.Files, save func(ctx context.Context) error) {
	command := &EvsFiles{evsState: self.evsState, command: newPending()}
	return command, func(ctx context.Context) error {
		command.stateLock.Lock()
		changes := command.command
		command.command = newPending()
		command.stateLock.Unlock()
		return command.settle(ctx, changes)
	}
}

var (
	errBuffering    = errors.New("a buffer is open already; sync ends it")
	errNotBuffering = errors.New("no buffer is open")
)

// Holds what is changed from here on.
func (self *EvsFiles) Buffer() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.buffer != nil {
		return errBuffering
	}
	self.buffer = newPending()
	self.buffer.isBuffer = true
	return nil
}

// Saves what the buffer holds, one push for each repository, and ends it.
func (self *EvsFiles) Sync(ctx context.Context) error {
	self.stateLock.Lock()
	changes := self.buffer
	self.buffer = nil
	self.stateLock.Unlock()
	if changes == nil {
		return errNotBuffering
	}
	return self.save(ctx, changes)
}

// Looks at EVS again where a command beside the script's files may have changed it: its folders, and git's files, which a
// checkout or a merge writes. What the script read of the other files is still what its changes are held to.
func (self *evsState) Forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.placeListings)
	self.forgetCount += 1
	maps.DeleteFunc(self.placeVersions, func(key placeKey, _ *Version) bool { return key.repo.Git })
}

// Begins another command of a shell that stays open: it finds the repositories and folders that are there now, and may
// replace as many files by itself as a script may. What the shell read of a file is still what its changes are held to.
func (self *EvsFiles) begin() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.placeListings)
	self.forgetCount += 1
	self.replacedCount, self.confirmed = 0, false
	if self.buffer == nil {
		self.knownRepos, self.repos = self.repos, nil
	}
}

// How many changes wait for sync, and whether a buffer is open.
func (self *EvsFiles) buffered() (count int, isOpen bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.buffer == nil {
		return 0, false
	}
	return self.buffer.count, true
}

// Drops what a buffer still holds, and answers how many changes that were.
func (self *EvsFiles) Drop() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dropped := self.buffer
	self.buffer = nil
	if dropped == nil {
		return 0
	}
	self.endUsesWithLock(dropped.openFiles...)
	return dropped.count
}
