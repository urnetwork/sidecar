//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A named pipe where a worktree's file or directory stood (DESIGN-COMPUTE §13.4's workspace row, §52.2; R-JJ-2): what
// runs in a workspace can put one there, and an open that waits for its other end never returns. No read or write
// through the worktree's file system waits for one, and one in a single worktree stops no upkeep of the device's store.

package sidecar_test

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// How long a call may take before the test counts it as waiting for the pipe's other end.
const gitPipeWait = 30 * time.Second

// Puts a pipe at name, whatever stood there moved aside.
func gitPipeAt(t *testing.T, name string) {
	t.Helper()
	if err := os.Rename(name, name+".aside"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(name, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Runs call beside the test and answers whether it returned, letting it go from the pipe at name where it did not.
func gitPipeReturns(t *testing.T, name string, call func()) bool {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
		return true
	case <-time.After(gitPipeWait):
	}
	for {
		// both ends at once: whoever waits to open either goes on, and then reads the end of the file
		if file, err := os.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			file.Close()
		}
		select {
		case <-done:
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Reading a file, listing a directory and writing a file refuse a pipe that stands there, and a file and a directory
// read as they did.
func TestGitFileSystemWaitsForNoPipe(t *testing.T) {
	dir := t.TempDir()
	fileSystem, closeFileSystem, err := sidecar.NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFileSystem() })
	pipe := filepath.Join(dir, "pipe")
	gitPipeAt(t, pipe)
	for _, test := range []struct {
		name string
		call func() error
	}{
		{"reading a file", func() error {
			file, err := fileSystem.Open("pipe")
			if err == nil {
				file.Close()
			}
			return err
		}},
		{"listing a directory", func() error {
			_, err := fileSystem.ReadDir("pipe")
			return err
		}},
		{"writing a file", func() error {
			file, err := fileSystem.Create("pipe", 0o600, false)
			if err == nil {
				file.Close()
			}
			return err
		}},
	} {
		var err error
		if !gitPipeReturns(t, pipe, func() { err = test.call() }) {
			t.Errorf("%s waited for the pipe", test.name)
		} else if err == nil {
			t.Errorf("%s took the pipe for one", test.name)
		}
	}

	for _, name := range []string{"b", "a", "c/d"} {
		if err := fileSystem.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		file, err := fileSystem.Create(name, 0o600, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, name); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		read, err := fileSystem.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(read)
		read.Close()
		if err != nil || string(content) != name {
			t.Fatalf("%s reads %q, %v", name, content, err)
		}
	}
	entries, err := fileSystem.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	names := ""
	for _, entry := range entries {
		names += entry.Name() + " "
	}
	if names != "a b c pipe " {
		t.Fatalf("the directory lists %q", names)
	}
	if _, err := fileSystem.Open("absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an absent file: %v", err)
	}
	if _, err := fileSystem.ReadDir("absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an absent directory: %v", err)
	}
}

// A store's upkeep that meets a pipe in one worktree's .git ends, removing nothing it cannot prove unreached, and the
// device's other worktrees go on fetching from the store.
func TestStoreUpkeepWaitsForNoPipe(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Now())
	pruneAge := time.Duration(0)
	world, writer, bundled := newGitStoreWorld(t, func(settings *sidecar.GitSettings) {
		settings.Clock = clock
		pruneAge = settings.StorePruneAge + settings.StorePruneInterval
	})
	dir := writer.Clone()
	push := func(name string) {
		t.Helper()
		writer.Commit(dir, name, map[string]*string{name: evsgit.Text(name + "\n")})
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the push: %s", out)
		}
	}
	push("base")
	held, other := newGitStoreRun(t, bundled), newGitStoreRun(t, bundled)
	for _, run := range []*gitStoreRun{held, other} {
		run.run("clone", gitWorldUrl(world))
	}
	// the first look marks a new store
	if err := bundled.Client.UpkeepGitStores(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".git/ur/store", ".git/worktrees"} {
		clock.Advance(pruneAge)
		pipe := filepath.Join(held.dir, filepath.FromSlash(name))
		gitPipeAt(t, pipe)
		var err error
		if !gitPipeReturns(t, pipe, func() { err = bundled.Client.UpkeepGitStores(t.Context()) }) {
			t.Fatalf("the upkeep waited for a pipe at %s", name)
		}
		if !errors.Is(err, sidecar.ErrGitStoreUnproven) {
			t.Fatalf("the upkeep with a pipe at %s: %v", name, err)
		}
		push("after a pipe at " + filepath.Base(name))
		other.run("fetch")
		gitStock(t, other.dir, "fsck", "--full", "--strict", "--no-dangling")
		if err := os.Remove(pipe); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(pipe+".aside", pipe); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	clock.Advance(pruneAge)
	if err := bundled.Client.UpkeepGitStores(t.Context()); err != nil {
		t.Fatal(err)
	}
	gitStock(t, held.dir, "fsck", "--full", "--strict", "--no-dangling")
}
