// The daemon's watch of the worktrees agents work in, for §16.18's filesystem capture (mcp's ingest_fsevents.go;
// MCP-M6-03): fsnotify on a worktree's top level and on every directory under it but git's own, those git ignores and
// other worktrees', a directory that appears added as it does. Each change's path is relative to the worktree's root,
// with / between segments; a chmod changes no bytes and is passed over. Nothing here logs a path (I-13).
//
//	one     every worktree of the daemon is watched by one fsnotify watcher, since a system allows a person few of
//	        them (Linux 128) and agents work in many worktrees at once
//	room    a watch takes from what the person's other programs watch with, so all of the daemon's together hold at
//	        most a part of it (urWorktreeWatchRoom, by system). fsnotify watches no tree on its own: a directory is one
//	        watch, and on macOS each file in it is an open file too
//	past    a worktree past Ingest.FileEventDirectoryCount directories or the room is not watched. One that grows past
//	        them is let go, a lost report
//	gather  what changes is reported once the worktree is quiet for Quiet, or Interval after its first change, and
//	        then no sooner than Interval after the last report, or nine times as long as that report's scans took
//
//	locks   fsnotify's Add and Remove wait on Windows for the goroutine that sends its events, so neither is called
//	        under stateLock, which the events' reader takes, nor by the reader itself: a worktree's own goroutine
//	        calls them, in the order of its events
//
// Safe for concurrent use.

package cli

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/urnetwork/sidecar/mcp"
)

// The most paths one report gathers. Past it the report says that it lost some.
const urWorktreeWatchGatherCount = 4096

// The daemon's watches: one fsnotify watcher from the first worktree to the last.
type urWorktreeWatches struct {
	// the most paths all worktrees hold together, and whether a file in a watched directory is one of them
	room       int
	filesCount bool

	stateLock sync.Mutex
	watcher   *fsnotify.Watcher
	held      map[string]*urWorktreeHeld
	// the worktrees watched
	count int
}

// One held path: a directory by a watch, or a file that its directory's watch opens.
type urWorktreeHeld struct {
	watch       *urWorktreeWatch
	isDirectory bool
}

// One worktree's watch.
type urWorktreeWatch struct {
	watches *urWorktreeWatches
	args    *mcp.IngestWorktreeWatchArgs
	// ends the watch, once
	done     chan struct{}
	doneOnce sync.Once
	finished chan struct{}
	// a change waits
	wake chan struct{}

	// under watches.stateLock: the directories held, and what changed since the last report
	directoryCount int
	changes        map[string]mcp.IngestFileOp
	lost           bool
	// directories gone or moved away since, still to take off the watcher
	gone []string
}

func newUrWorktreeWatches() *urWorktreeWatches {
	room, filesCount := urWorktreeWatchRoom()
	return &urWorktreeWatches{room: room, filesCount: filesCount, held: map[string]*urWorktreeHeld{}}
}

// mcp.IngestWorktreeWatch. See the file header.
func (self *urWorktreeWatches) watch(args *mcp.IngestWorktreeWatchArgs) (func(), error) {
	ignored, err := args.Ignored("")
	if err != nil {
		return nil, err
	}
	watch := &urWorktreeWatch{
		watches:  self,
		args:     args,
		done:     make(chan struct{}),
		finished: make(chan struct{}),
		wake:     make(chan struct{}, 1),
		changes:  map[string]mcp.IngestFileOp{},
	}
	if err := self.begin(); err != nil {
		return nil, err
	}
	if err := watch.add(args.Root, ignored); err != nil {
		self.release(watch)
		return nil, err
	}
	go watch.run()
	return func() {
		watch.end()
		<-watch.finished
	}, nil
}

// The watcher, there while any worktree is watched.
func (self *urWorktreeWatches) current() *fsnotify.Watcher {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.watcher
}

// Counts a worktree in, starting the watcher with the first.
func (self *urWorktreeWatches) begin() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.watcher == nil {
		watcher, err := fsnotify.NewWatcher()
		if err != nil {
			return err
		}
		self.watcher = watcher
		go self.read(watcher)
	}
	self.count += 1
	return nil
}

// Lets go of a worktree's paths, and of the watcher with the last worktree.
func (self *urWorktreeWatches) release(watch *urWorktreeWatch) {
	watcher, directories, last := func() (*fsnotify.Watcher, []string, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		directories := watch.gone
		for path, held := range self.held {
			if held.watch == watch {
				delete(self.held, path)
				if held.isDirectory {
					directories = append(directories, path)
				}
			}
		}
		self.count -= 1
		watcher := self.watcher
		if self.count == 0 {
			self.watcher = nil
		}
		return watcher, directories, self.count == 0
	}()
	if last {
		// its reader ends with it
		watcher.Close()
		return
	}
	for _, directory := range directories {
		// one that is gone is no longer the watcher's either, which it says as an error
		watcher.Remove(directory)
	}
}

// The watcher's events, each to its directory's worktree, until the watcher closes.
func (self *urWorktreeWatches) read(watcher *fsnotify.Watcher) {
	events, errs := watcher.Events, watcher.Errors
	for events != nil || errs != nil {
		select {
		case event, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			self.note(event)
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			if errors.Is(err, fsnotify.ErrEventOverflow) {
				self.noteLost()
			}
		}
	}
}

// One event, noted with its worktree.
func (self *urWorktreeWatches) note(event fsnotify.Event) {
	var op mcp.IngestFileOp
	switch {
	case event.Has(fsnotify.Create):
		op = mcp.IngestFileCreate
	case event.Has(fsnotify.Write):
		op = mcp.IngestFileWrite
	case event.Has(fsnotify.Remove):
		op = mcp.IngestFileDelete
	case event.Has(fsnotify.Rename):
		op = mcp.IngestFileRename
	default:
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	directory, ok := self.held[filepath.Dir(event.Name)]
	if !ok {
		return
	}
	watch := directory.watch
	if op == mcp.IngestFileDelete || op == mcp.IngestFileRename {
		if gone, ok := self.held[event.Name]; ok {
			delete(self.held, event.Name)
			if gone.isDirectory {
				// gone or moved away, with all that was held in it
				watch.gone = append(watch.gone, event.Name)
				watch.directoryCount -= 1
				inside := event.Name + string(filepath.Separator)
				for path, held := range self.held {
					if strings.HasPrefix(path, inside) {
						delete(self.held, path)
						if held.isDirectory {
							watch.gone = append(watch.gone, path)
							watch.directoryCount -= 1
						}
					}
				}
			}
		}
	}
	relative, err := filepath.Rel(watch.args.Root, event.Name)
	if err != nil || filepath.Base(relative) == urFileWatchGitDirectory {
		return
	}
	watch.noteWithLock(filepath.ToSlash(relative), op)
}

// Lost events, which no one can say were whose.
func (self *urWorktreeWatches) noteLost() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	told := map[*urWorktreeWatch]bool{}
	for _, held := range self.held {
		if !told[held.watch] {
			told[held.watch] = true
			held.watch.lost = true
			held.watch.wakeUp()
		}
	}
}

func (self *urWorktreeWatch) noteWithLock(path string, op mcp.IngestFileOp) {
	if _, ok := self.changes[path]; !ok && urWorktreeWatchGatherCount <= len(self.changes) {
		self.lost = true
	} else {
		self.changes[path] = op
	}
	self.wakeUp()
}

func (self *urWorktreeWatch) wakeUp() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

func (self *urWorktreeWatch) end() {
	self.doneOnce.Do(func() { close(self.done) })
}

// Holds directory and every directory under it that is the worktree's, ignored naming those git ignores there.
func (self *urWorktreeWatch) add(directory string, ignored map[string]bool) error {
	return filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			// a directory removed under the walk, or one the person may not read, is no error of the watch's
			return nil
		}
		if !entry.IsDir() {
			if self.watches.filesCount {
				return self.hold(path, false)
			}
			return nil
		}
		relative, err := filepath.Rel(self.args.Root, path)
		if err != nil {
			return err
		}
		if entry.Name() == urFileWatchGitDirectory || ignored[filepath.ToSlash(relative)] {
			return filepath.SkipDir
		}
		if relative != "." {
			if _, err := os.Lstat(filepath.Join(path, urFileWatchGitDirectory)); err == nil {
				// another worktree or repository, whose changes are none of this one's
				return filepath.SkipDir
			}
		}
		return self.hold(path, true)
	})
}

// Holds one path: a directory by a watch, and a file where the directory's watch opens it.
func (self *urWorktreeWatch) hold(path string, isDirectory bool) error {
	watches := self.watches
	watcher, err := func() (*fsnotify.Watcher, error) {
		watches.stateLock.Lock()
		defer watches.stateLock.Unlock()
		if _, ok := watches.held[path]; ok {
			return nil, nil
		}
		if watches.room <= len(watches.held) || (isDirectory && self.args.DirectoryCount <= self.directoryCount) {
			return nil, errUrFileWatchTooMany
		}
		watches.held[path] = &urWorktreeHeld{watch: self, isDirectory: isDirectory}
		if !isDirectory {
			return nil, nil
		}
		self.directoryCount += 1
		return watches.watcher, nil
	}()
	if err != nil || watcher == nil {
		return err
	}
	if err := watcher.AddWith(path, fsnotify.WithBufferSize(urWorktreeWatchBufferByteCount)); err != nil {
		watches.stateLock.Lock()
		defer watches.stateLock.Unlock()
		if held, ok := watches.held[path]; ok && held.watch == self {
			delete(watches.held, path)
			self.directoryCount -= 1
		}
		if errors.Is(err, fs.ErrNotExist) {
			// removed under the walk
			return nil
		}
		return err
	}
	return nil
}

// What changed since the last report, whether some was lost, and the directories to take off the watcher.
func (self *urWorktreeWatch) take() ([]*mcp.IngestFileChange, bool, []string) {
	self.watches.stateLock.Lock()
	defer self.watches.stateLock.Unlock()
	changes := []*mcp.IngestFileChange{}
	for _, path := range slices.Sorted(maps.Keys(self.changes)) {
		changes = append(changes, &mcp.IngestFileChange{Path: path, Op: self.changes[path]})
	}
	lost, gone := self.lost, self.gone
	self.changes, self.lost, self.gone = map[string]mcp.IngestFileOp{}, false, nil
	return changes, lost, gone
}

// Takes the gone directories off the watcher and holds those among what changed, but for what git ignores in each.
func (self *urWorktreeWatch) follow(changes []*mcp.IngestFileChange, gone []string) error {
	watcher := self.watches.current()
	for _, directory := range gone {
		// the watcher may have let go of it by itself, which it says as an error
		watcher.Remove(directory)
	}
	for _, change := range changes {
		path := filepath.Join(self.args.Root, filepath.FromSlash(change.Path))
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if self.watches.filesCount {
				if err := self.hold(path, false); err != nil {
					return err
				}
			}
			continue
		}
		ignored, err := self.args.Ignored(change.Path)
		if err != nil {
			return err
		}
		if err := self.add(path, ignored); err != nil {
			return err
		}
	}
	return nil
}

// Waits d, and answers whether the watch goes on.
func (self *urWorktreeWatch) wait(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-self.done:
		return false
	}
}

// Waits until the worktree has been quiet for Quiet, Interval at most, and answers whether the watch goes on.
func (self *urWorktreeWatch) settle() bool {
	quiet, limit := time.NewTimer(self.args.Quiet), time.NewTimer(self.args.Interval)
	defer quiet.Stop()
	defer limit.Stop()
	for {
		select {
		case <-self.wake:
			quiet.Reset(self.args.Quiet)
		case <-quiet.C:
			return true
		case <-limit.C:
			return true
		case <-self.done:
			return false
		}
	}
}

// Reports what gathers, one report at a time, until the watch ends.
func (self *urWorktreeWatch) run() {
	defer close(self.finished)
	defer self.watches.release(self)
	for {
		select {
		case <-self.wake:
		case <-self.done:
			return
		}
		if !self.settle() {
			return
		}
		changes, lost, gone := self.take()
		past := self.follow(changes, gone)
		if lost || past != nil {
			self.args.Lost()
		}
		started := time.Now()
		if 0 < len(changes) {
			self.args.Changed(changes)
		}
		if past != nil {
			// past what may be held: the worktree is its hooks' scans' alone from here
			return
		}
		if !self.wait(max(self.args.Interval, 9*time.Since(started))) {
			return
		}
	}
}
