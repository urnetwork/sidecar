//go:build !ios_extension && !sidecar_http && !sdk_mobile_bind && ((linux && !android) || (darwin && !ios))

// A Drop of a worktree with an ignored file whose times don't say that it changed (thread_drop_snapshot.go).
package sidecar

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A program that goes on writing into a file through a memory map moves the file's times with its first write alone. What it
// wrote after the person looked isn't what they said may go.
func TestThreadDropSeesAWriteThroughAMemoryMap(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	name := filepath.Join(world.tree, "build.cache")
	file, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := syscall.Mmap(int(file.Fd()), 0, int(info.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(mapped)
	copy(mapped, "running")
	world.file(t, threadDropWorktreeFound)
	choice, seen, err := world.preview(t, ThreadDrop)
	if err != nil || seen.Blocked != "" {
		t.Fatalf("the sheet %+v, %v", seen, err)
	}

	copy(mapped, "results")
	if err := world.harness.ApplyThread(t.Context(), choice, seen.Digest, SidecarActConfirmed); !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("a file written since the person looked went on their yes: %v", err)
	}
	if content, err := os.ReadFile(name); err != nil || string(content) != "results\n" {
		t.Fatalf("the refused Drop left %q, %v", content, err)
	}

	world.decide(t, ThreadDrop)
	if _, err := os.Stat(world.tree); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the worktree stands: %v", err)
	}
}

// Only what changed last is read, and the same files however long the person takes to confirm. A file from under a wrong
// clock hides no other, and one too large for a look goes by its times and keeps no smaller one from being read.
func TestThreadDropReadsWhatChangedLast(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	view, err := openThreadGitFileSystem(world.tree, world.store.Settings().Scan)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	now := time.Now()
	inventory := []threadDropStat{}
	wants := map[string]bool{}
	for _, file := range []struct {
		name  string
		age   time.Duration
		reads bool
		// a size other than the file's own
		size int64
	}{
		{name: "huge.cache", age: time.Hour, size: threadDropRecentByteCount},
		{name: "built.cache", age: time.Hour + time.Minute},
		{name: "late.cache", age: time.Hour + time.Minute - time.Second, reads: true},
		{name: "last.cache", age: time.Hour, reads: true},
		{name: "ahead.cache", age: -time.Hour, reads: true},
	} {
		threadTestWrite(t, world.tree, file.name, file.name)
		size := cmp.Or(file.size, int64(len(file.name)))
		inventory = append(inventory, threadDropStat{Path: file.name, Size: size, FileId: 1, FileChange: now.Add(-file.age).UnixNano()})
		wants[file.name] = file.reads
	}
	// a file that isn't ignored, or that its disk doesn't tell, was read on the way
	inventory = append(inventory, threadDropStat{Path: "file", Size: 9, Digest: sha256.Sum256([]byte("unstaged\n"))})
	for _, after := range []time.Duration{0, 10 * time.Minute} {
		snapshot := &threadDropSnapshot{Inventory: append([]threadDropStat{}, inventory...)}
		if err := snapshot.digestRecent(t.Context(), view, now.Add(after)); err != nil {
			t.Fatal(err)
		}
		for i, stat := range snapshot.Inventory {
			want := inventory[i].Digest
			if wants[stat.Path] {
				want = sha256.Sum256([]byte(stat.Path))
			}
			if stat.Digest != want {
				t.Errorf("%s later, %s has the digest %x, not %x", after, stat.Path, stat.Digest, want)
			}
		}
	}
	short := &threadDropSnapshot{Inventory: append([]threadDropStat{}, inventory...)}
	short.Inventory[3].Size--
	if err := short.digestRecent(t.Context(), view, now); !errors.Is(err, ErrThreadReviewChanged) {
		t.Errorf("a file that grew since its times were asked for: %v", err)
	}
}

// A network drive's client answers for a file's times from memory until somebody opens the file.
func TestThreadDropAsksForTimesOfAnOpenFile(t *testing.T) {
	directory := t.TempDir()
	remembered, written := filepath.Join(directory, "remembered"), filepath.Join(directory, "written")
	threadTestWrite(t, directory, "remembered", "old\n")
	threadTestWrite(t, directory, "written", "written elsewhere\n")
	current := remembered
	look := func() (fs.FileInfo, error) { return os.Lstat(current) }
	info, err := threadDropLook(func() (io.ReadCloser, error) {
		current = written
		return io.NopCloser(strings.NewReader("")), nil
	}, look)
	if err != nil || info.Size() != int64(len("written elsewhere\n")) {
		t.Errorf("the times are from before the file was opened: %v, %v", info, err)
	}
	if info, err := threadDropLook(func() (io.ReadCloser, error) { return nil, fs.ErrPermission }, look); err != nil || info == nil {
		t.Errorf("a file that nobody may read: %v, %v", info, err)
	}
	if _, err := threadDropLook(func() (io.ReadCloser, error) { return nil, fs.ErrNotExist }, look); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that went: %v", err)
	}
}
