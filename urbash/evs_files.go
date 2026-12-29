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
// A file is saved when it is closed, and what one command changes is saved together once it ends (ForCommand). Between
// Buffer and Sync all of it is held, and the script sees its own changes. EVS keeps no empty folder: one that a script
// makes is there for the script, and stays once a file is in it.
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
	// Ends the script, once the person has to be asked or said no.
	stop func(err error)

	stateLock sync.Mutex
	repos     []*Repo
	// Changes between Buffer and Sync, nil outside of them.
	buffer        *pending
	placeListings map[placeKey]*listing
	// The version each path was last read or saved at.
	placeVersions map[placeKey]*Version
	// Folders the script made, or emptied, which EVS doesn't have.
	madeFolders map[placeKey]bool
	// Folders it removed. EVS lists one until the removal of its files is saved.
	goneFolders map[placeKey]bool
	// How many files that were there the script has replaced or removed, and whether the person allowed many.
	replacedCount int
	confirmed     bool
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
func NewEvsFiles(evs Evs, settings *Settings, now func() time.Time, stop func(err error)) *EvsFiles {
	return &EvsFiles{evsState: &evsState{evs: evs, settings: settings, now: now, stop: stop,
		placeListings: map[placeKey]*listing{}, placeVersions: map[placeKey]*Version{}, madeFolders: map[placeKey]bool{}, goneFolders: map[placeKey]bool{}}}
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
	entries, err := self.evs.List(ctx, place)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, bash.ErrNotDirectory) {
		return nil, err
	}
	fresh := &listing{nameEntries: map[string]*Entry{}, err: err, at: self.now()}
	for _, entry := range entries {
		fresh.nameEntries[entry.Name] = entry
	}
	self.stateLock.Lock()
	self.placeListings[key] = fresh
	self.stateLock.Unlock()
	return fresh, err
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
	if change := self.changed(place); change != nil && !change.Remove {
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
	case entry.Folder && self.isGone(place):
		return kindNone, nil
	case entry.Folder:
		return kindFolder, nil
	case self.changed(place) != nil:
		return kindNone, nil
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

// Whether a folder that EVS still lists is one the script removed.
func (self *EvsFiles) isGone(place *Place) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isGoneWithLock(place.key())
}

func (self *EvsFiles) isGoneWithLock(key placeKey) bool {
	return self.goneFolders[key] && slices.ContainsFunc(self.layersWithLock(), func(layer *pending) bool { return layer.empties(key.repo, key.path) })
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

// Why there is nothing at a place: something on its way may be a file.
func (self *EvsFiles) absent(ctx context.Context, place *Place) error {
	for folder := path.Dir(place.Path); folder != "."; folder = path.Dir(folder) {
		if kind, err := self.kind(ctx, &Place{Repo: place.Repo, Ref: place.Ref, Path: folder}); err == nil && kind == kindFile {
			return bash.ErrNotDirectory
		}
	}
	return fs.ErrNotExist
}

// A file's info. Its size and time are asked for once somebody wants them, since looking around takes neither.
type evsInfo struct {
	name      string
	mode      fs.FileMode
	generated bool
	ask       func() *Version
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
	return &evsInfo{name: name, mode: mode, generated: place.Path == gitName, ask: sync.OnceValue(func() *Version {
		if kind == kindFolder {
			return &Version{Time: self.now()}
		}
		if change := self.changed(place); change != nil {
			return &Version{ByteCount: int64(len(change.Content)), Time: self.now()}
		}
		if siblings != nil {
			if version := siblings.version(place.Path); version != nil {
				return version
			}
		}
		version, err := self.version(ctx, place, true)
		if err != nil || version == nil {
			// a listing goes on without what it couldn't learn
			return &Version{Time: self.now()}
		}
		return version
	})}
}

// Asks for the versions of a folder's files together, once the first is wanted.
type versionLoader struct {
	load func() map[string]*Version
}

func (self *versionLoader) version(path string) *Version { return self.load()[path] }

func (self *EvsFiles) versionsOf(ctx context.Context, places []*Place) *versionLoader {
	return &versionLoader{load: sync.OnceValue(func() map[string]*Version {
		pathVersions, resultLock := map[string]*Version{}, sync.Mutex{}
		waiting, group := make(chan *Place), sync.WaitGroup{}
		for range min(self.settings.StatCount, len(places)) {
			group.Go(func() {
				for place := range waiting {
					if version, err := self.version(ctx, place, true); err == nil && version != nil {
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
	entries, files := []fs.DirEntry{}, []*Place{}
	loader := &versionLoader{}
	for child, kind := range nameKinds {
		one := &Place{Repo: place.Repo, Ref: place.Ref, Path: path.Join(place.Path, child)}
		if kind == kindFile && self.changed(one) == nil {
			files = append(files, one)
		}
		entries = append(entries, fs.FileInfoToDirEntry(self.info(ctx, one, kind, child, loader)))
	}
	loader.load = self.versionsOf(ctx, files).load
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
		for name := range nameKinds {
			if self.isGoneWithLock(placeKey{repo: place.Repo, path: below + name}) {
				delete(nameKinds, name)
			}
		}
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
		return errors.New("a repository is made by the person, with ur repo create")
	case place.Path == "" || place.Repo.Locked:
		return fs.ErrPermission
	case place.Repo.ReadOnly != "":
		return errors.New(place.Repo.ReadOnly)
	case place.Ref != "":
		return errors.New("only a repository's default branch can be changed here")
	case isGitPath(place.Path):
		return errors.New("only git changes its own files")
	}
	return nil
}

func (self *EvsFiles) Open(ctx context.Context, name string, flag int) (bash.File, error) {
	place, kind, err := self.find(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	writes := flag&(os.O_WRONLY|os.O_RDWR) != 0
	switch {
	case !writes && kind == kindNone:
		return nil, pathError("open", name, self.absent(ctx, place))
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
		folder := &Place{Repo: place.Repo, Path: path.Dir(place.Path)}
		if folder.Path == "." {
			folder.Path = ""
		}
		if kind, err := self.kind(ctx, folder); err != nil || kind != kindFolder {
			if err == nil {
				err = self.absent(ctx, place)
			}
			return nil, pathError("open", name, err)
		}
	}
	file := &writtenFile{ctx: ctx, files: self, place: place, name: name}
	if flag&os.O_TRUNC == 0 && kind == kindFile {
		content, err := self.content(ctx, place)
		if err != nil {
			return nil, pathError("open", name, err)
		}
		file.content = content
	}
	if file.base, err = self.baseOf(ctx, place); err != nil {
		return nil, pathError("open", name, err)
	}
	return file, nil
}

// The version a change of a path is made on: the one the script read or saved last, or else the one that is there.
func (self *evsState) baseOf(ctx context.Context, place *Place) (*Version, error) {
	self.stateLock.Lock()
	version, known := self.placeVersions[place.key()]
	self.stateLock.Unlock()
	if known {
		return version, nil
	}
	return self.version(ctx, place, false)
}

func (self *evsState) noteVersion(place *Place, version *Version) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.placeVersions[place.key()] = version
}

// A whole file, up to what a script's changes may hold.
func (self *EvsFiles) content(ctx context.Context, place *Place) ([]byte, error) {
	if change := self.changed(place); change != nil {
		return bytes.Clone(change.Content), nil
	}
	held := &heldContent{left: self.settings.HoldByteCount}
	version, err := self.evs.Read(ctx, place, held)
	if held.over {
		return nil, errTooLarge
	}
	if err != nil {
		return nil, err
	}
	self.noteVersion(place, version)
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

// A file open to read.
type readFile struct {
	io.Reader
	err  error
	stop func()
}

func (self *readFile) Read(buffer []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	return self.Reader.Read(buffer)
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
	if change := self.changed(place); change != nil {
		return &readFile{Reader: bytes.NewReader(change.Content)}, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	reader, writer := io.Pipe()
	begun := &begunWriter{writer: writer, begun: make(chan struct{})}
	ended := make(chan error, 1)
	go func() {
		version, err := self.evs.Read(ctx, place, begun)
		if err == nil {
			self.noteVersion(place, version)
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
	return &readFile{Reader: reader, stop: stop}, nil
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

// A file open to write. It is held until it is closed.
type writtenFile struct {
	ctx     context.Context
	files   *EvsFiles
	place   *Place
	name    string
	content []byte
	base    *Version
	closed  bool
}

func (self *writtenFile) Read([]byte) (int, error) { return 0, fs.ErrPermission }

func (self *writtenFile) Write(data []byte) (int, error) {
	if self.files.settings.HoldByteCount < int64(len(self.content)+len(data)) {
		return 0, pathError("write", self.name, errTooLarge)
	}
	self.content = append(self.content, data...)
	return len(data), nil
}

func (self *writtenFile) Close() error {
	if self.closed {
		return nil
	}
	self.closed = true
	if err := self.ctx.Err(); err != nil {
		// a stopped script leaves no half of a file
		return pathError("close", self.name, err)
	}
	content := self.content
	if content == nil {
		content = []byte{}
	}
	return self.files.change(self.ctx, self.place.Repo, &Change{Path: self.place.Path, Content: content, Base: self.base})
}

// Takes changes of a repository in: into the command's, or the buffer's, or saves them at once.
func (self *EvsFiles) change(ctx context.Context, repo *Repo, changes ...*Change) error {
	self.stateLock.Lock()
	target := self.command
	if target == nil {
		target = self.buffer
	}
	alone := target == nil
	if alone {
		target = newPending()
	}
	for _, change := range changes {
		target.add(repo, change)
	}
	over := self.settings.HoldByteCount < target.byteCount || self.settings.HoldCount < target.count
	self.stateLock.Unlock()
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

// Puts a command's changes into the buffer, or saves them where there is none.
func (self *EvsFiles) settle(ctx context.Context, changes *pending) error {
	self.stateLock.Lock()
	if self.buffer != nil {
		for repo := range changes.repoChanges {
			for _, change := range changes.changes(repo) {
				self.buffer.add(repo, change)
			}
		}
		self.stateLock.Unlock()
		return nil
	}
	self.stateLock.Unlock()
	return self.save(ctx, changes)
}

// Saves changes, one push for each repository. What of one fails leaves the others saved.
func (self *evsState) save(ctx context.Context, changes *pending) error {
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
	shown, err := self.shownNames(ctx)
	if err != nil {
		return err
	}
	repoNames := map[*Repo]string{}
	for name, repo := range shown {
		repoNames[repo] = name
	}
	errs := []error{}
	for _, repo := range changes.repos() {
		saved := changes.saved(repo)
		if len(saved) == 0 {
			continue
		}
		versions, err := self.evs.Save(ctx, repo, saved)
		if err != nil {
			errs = append(errs, self.unsaved(repo, repoNames[repo], saved, err))
			continue
		}
		self.noteSaved(repo, saved, versions)
	}
	return errors.Join(errs...)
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
		self.stop(err)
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
	for i, change := range changes {
		key := placeKey{repo: repo, path: change.Path}
		self.placeVersions[key] = nil
		if !change.Remove && i < len(versions) {
			self.placeVersions[key] = versions[i]
		}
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
	if errors.Is(err, fs.ErrNotExist) && !strings.Contains(strings.Trim(name, "/"), "/") {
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
	parent := &Place{Repo: place.Repo, Path: path.Dir(place.Path)}
	if parent.Path == "." {
		parent.Path = ""
	}
	if kind, err := self.kind(ctx, parent); err != nil || kind != kindFolder {
		if err == nil {
			err = self.absent(ctx, place)
		}
		return pathError("mkdir", name, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.madeFolders[place.key()] = true
	delete(self.goneFolders, place.key())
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
			err = errors.New("a repository is removed by the person, with ur evs delete")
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
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.madeFolders, place.key())
		self.goneFolders[place.key()] = true
		return nil
	}
	base, err := self.baseOf(ctx, place)
	if err != nil {
		return pathError("remove", name, err)
	}
	self.keepFolder(place)
	return self.change(ctx, place.Repo, &Change{Path: place.Path, Remove: true, Base: base})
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
	target, targetKind, err := self.find(ctx, "rename", to)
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
	paths := []string{source.Path}
	if kind == kindFolder {
		if paths, err = self.filesBelow(ctx, source); err != nil {
			return pathError("rename", from, err)
		}
	}
	changes, byteCount := []*Change{}, int64(0)
	for _, moved := range paths {
		place := &Place{Repo: source.Repo, Path: moved}
		content, err := self.content(ctx, place)
		if err != nil {
			return pathError("rename", from, err)
		}
		if byteCount += int64(len(content)); self.settings.HoldByteCount < byteCount {
			return pathError("rename", from, errTooLarge)
		}
		base, err := self.baseOf(ctx, place)
		if err != nil {
			return pathError("rename", from, err)
		}
		reached := &Place{Repo: source.Repo, Path: target.Path + strings.TrimPrefix(moved, source.Path)}
		over, err := self.baseOf(ctx, reached)
		if err != nil {
			return pathError("rename", to, err)
		}
		changes = append(changes, &Change{Path: reached.Path, Content: content, Base: over}, &Change{Path: moved, Remove: true, Base: base})
	}
	self.stateLock.Lock()
	for key := range self.madeFolders {
		// the folders it was in go with it
		if key.repo == source.Repo && (key.path == source.Path || strings.HasPrefix(key.path, source.Path+"/")) {
			delete(self.madeFolders, key)
			self.madeFolders[placeKey{repo: key.repo, path: target.Path + strings.TrimPrefix(key.path, source.Path)}] = true
		}
	}
	self.stateLock.Unlock()
	self.keepFolder(source)
	return self.change(ctx, source.Repo, changes...)
}

// Every file below a folder.
func (self *EvsFiles) filesBelow(ctx context.Context, folder *Place) ([]string, error) {
	name := self.nameOf(ctx, folder)
	entries, err := self.ReadDir(ctx, name)
	if err != nil {
		return nil, err
	}
	paths := []string{}
	for _, entry := range entries {
		child := &Place{Repo: folder.Repo, Ref: folder.Ref, Path: path.Join(folder.Path, entry.Name())}
		if !entry.IsDir() {
			paths = append(paths, child.Path)
			continue
		}
		below, err := self.filesBelow(ctx, child)
		if err != nil {
			return nil, err
		}
		paths = append(paths, below...)
	}
	return paths, nil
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
	maps.DeleteFunc(self.placeVersions, func(key placeKey, _ *Version) bool { return key.repo.Git })
}

// Drops what a buffer still holds, and answers how many changes that were.
func (self *EvsFiles) Drop() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.buffer == nil {
		return 0
	}
	count := self.buffer.count
	self.buffer = nil
	return count
}
