//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A named pipe where a repository's directory stood (thread_git_fs.go): the scan of a person's repositories answers
// instead of waiting for the pipe's other end.

package sidecar

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Neither listing a directory nor finding the packs waits for a pipe that stands in the directory's place.
func TestThreadRepositoryWaitsForNoPipe(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git", "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	fileSystem, err := openThreadGitFileSystem(dir, DefaultThreadScanSettings())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fileSystem.Close() })
	for _, test := range []struct {
		name string
		call func() error
	}{
		{name: ".git/worktrees", call: func() error {
			_, err := fileSystem.ReadDir(".git/worktrees")
			return err
		}},
		{name: ".git/objects/pack", call: func() error {
			_, err := fileSystem.openPacks(fileSystem.common, "objects/pack", nil)
			return err
		}},
	} {
		pipe := filepath.Join(dir, filepath.FromSlash(test.name))
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- test.call() }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: a pipe read as a directory", test.name)
			}
		case <-time.After(30 * time.Second):
			t.Errorf("%s: the read waits for the pipe's other end", test.name)
			// a writer lets the read go
			if file, err := os.OpenFile(pipe, os.O_RDWR, 0); err == nil {
				<-done
				file.Close()
			}
		}
	}
}
