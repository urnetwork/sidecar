package cli

// The daemon's watch of the worktrees agents work in: what it leaves out, how it gathers, what it refuses, and that
// one watcher serves every worktree and is let go with the last.

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/mcp"
)

// A worktree with a file, git's directory, an ignored directory and another worktree inside, and its reports.
type testWorktreeWatch struct {
	t       *testing.T
	root    string
	reports chan []*mcp.IngestFileChange
	lost    chan struct{}
}

func newTestWorktreeWatch(t *testing.T) *testWorktreeWatch {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self := &testWorktreeWatch{t: t, root: root, reports: make(chan []*mcp.IngestFileChange, 64), lost: make(chan struct{}, 64)}
	for _, directory := range []string{".git", "kept", "ignored/deep", "other/.git", "other/inside"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(directory)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return self
}

func (self *testWorktreeWatch) args(directoryCount int, quiet time.Duration) *mcp.IngestWorktreeWatchArgs {
	return &mcp.IngestWorktreeWatchArgs{
		Root: self.root, DirectoryCount: directoryCount, Quiet: quiet, Interval: 4 * quiet,
		Ignored: func(directory string) (map[string]bool, error) {
			return map[string]bool{"ignored": true, "made/ignored": true}, nil
		},
		Changed: func(changes []*mcp.IngestFileChange) { self.reports <- changes },
		Lost:    func() { self.lost <- struct{}{} },
	}
}

func (self *testWorktreeWatch) write(path string) {
	self.t.Helper()
	if err := os.WriteFile(filepath.Join(self.root, filepath.FromSlash(path)), []byte("x\n"), 0o644); err != nil {
		self.t.Fatal(err)
	}
}

// Waits until watches holds the directory, or let go of it, which nothing tells.
func (self *testWorktreeWatch) awaitHeld(watches *urWorktreeWatches, directory string, held bool) {
	self.t.Helper()
	deadline := time.After(urTestTimeout)
	for watches.holds(filepath.Join(self.root, filepath.FromSlash(directory))) != held {
		select {
		case <-deadline:
			self.t.Fatalf("%s is still not as it should be: held %t", directory, held)
		default:
			runtime.Gosched()
		}
	}
}

// The paths of the reports up to one naming path.
func (self *testWorktreeWatch) await(path string) []string {
	self.t.Helper()
	paths := []string{}
	for {
		select {
		case changes := <-self.reports:
			for _, change := range changes {
				paths = append(paths, change.Path)
			}
			if slices.Contains(paths, path) {
				return paths
			}
		case <-self.t.Context().Done():
			self.t.Fatalf("no report of %s", path)
		}
	}
}

func TestWorktreeWatchReportsWhatIsTheWorktrees(t *testing.T) {
	watches := newUrWorktreeWatches()
	worktree := newTestWorktreeWatch(t)
	stop, err := watches.watch(worktree.args(64, 20*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{".git/index", "ignored/deep/out", "other/inside/file", "a.txt", "kept/b.txt"} {
		worktree.write(path)
	}
	paths := worktree.await("kept/b.txt")
	if !slices.Contains(paths, "a.txt") {
		paths = append(paths, worktree.await("a.txt")...)
	}
	// a directory made since is watched, but for what git ignores in it
	for _, directory := range []string{"made/ignored", "made/kept"} {
		if err := os.MkdirAll(filepath.Join(worktree.root, filepath.FromSlash(directory)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	paths = append(paths, worktree.await("made")...)
	worktree.awaitHeld(watches, "made/kept", true)
	worktree.write("made/ignored/out")
	worktree.write("made/kept/c.txt")
	paths = append(paths, worktree.await("made/kept/c.txt")...)
	for _, path := range paths {
		if !slices.Contains([]string{"a.txt", "kept/b.txt", "made", "made/kept", "made/ignored", "made/kept/c.txt"}, path) {
			t.Errorf("%s was reported", path)
		}
	}
	// a directory removed is let go of
	if err := os.RemoveAll(filepath.Join(worktree.root, "made")); err != nil {
		t.Fatal(err)
	}
	worktree.awaitHeld(watches, "made/kept", false)
	stop()
	if len(watches.held) != 0 || watches.watcher != nil {
		t.Errorf("%d paths are held once no worktree is watched", len(watches.held))
	}
}

func (self *urWorktreeWatches) holds(path string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.held[path]
	return ok
}

// A thousand writes in one go are a report or two, not a thousand.
func TestWorktreeWatchGathers(t *testing.T) {
	worktree := newTestWorktreeWatch(t)
	stop, err := newUrWorktreeWatches().watch(worktree.args(64, 100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	for range 1000 {
		worktree.write("kept/log")
	}
	worktree.write("kept/last")
	worktree.await("kept/last")
	stop()
	if 8 < len(worktree.reports) {
		t.Errorf("%d reports are left of 1,000 writes", len(worktree.reports))
	}
}

// Past its own directories or the daemon's room a worktree is refused, and what it took is given back. One watcher
// serves the others.
func TestWorktreeWatchRefusesPastItsRoom(t *testing.T) {
	watches := newUrWorktreeWatches()
	watches.room, watches.filesCount = 5, false
	first, second, third := newTestWorktreeWatch(t), newTestWorktreeWatch(t), newTestWorktreeWatch(t)
	if _, err := watches.watch(first.args(1, time.Millisecond)); !errors.Is(err, errUrFileWatchTooMany) {
		t.Fatalf("past its directories: %v", err)
	}
	if watches.watcher != nil || len(watches.held) != 0 {
		t.Fatal("a refused worktree holds on")
	}
	stopFirst, err := watches.watch(first.args(64, time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	watcher := watches.watcher
	stopSecond, err := watches.watch(second.args(64, time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if watches.watcher != watcher {
		t.Error("the second worktree has a watcher of its own")
	}
	if _, err := watches.watch(third.args(64, time.Millisecond)); !errors.Is(err, errUrFileWatchTooMany) {
		t.Errorf("past the daemon's room: %v", err)
	}
	stopFirst()
	stopThird, err := watches.watch(third.args(64, time.Millisecond))
	if err != nil {
		t.Errorf("a worktree isn't watched once another is let go: %v", err)
	}
	// the first directory past the room lets the worktree go, once
	if err := os.MkdirAll(filepath.Join(third.root, "more", "and", "more"), 0o755); err != nil {
		t.Fatal(err)
	}
	select {
	case <-third.lost:
	case <-t.Context().Done():
		t.Fatal("a worktree grown past the room says nothing")
	}
	stopThird()
	stopSecond()
	if watches.watcher != nil || len(watches.held) != 0 {
		t.Error("the watcher outlives its worktrees")
	}
}
