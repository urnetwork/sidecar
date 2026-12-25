//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A named pipe in a run's workspace (harness_workspace.go), as a program of the run may leave one: each file tool answers
// at once and lets the path's lock go.

package sidecar

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Read, edit and write refuse a pipe, saying that it is no file, grep passes over it, and the files beside it are read,
// edited and written as they were.
func TestHarnessFileToolsWaitForNoPipe(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	if _, err := workspace.WriteFile("notes.txt", []byte("one\n")); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(workspace.root.Name(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	tools := harnessTestFileTools(t)
	for _, test := range []struct {
		name    string
		args    string
		refused bool
	}{
		{name: "read", args: `{"path":"pipe"}`, refused: true},
		{name: "edit", args: `{"path":"pipe","edits":[{"oldText":"one","newText":"two"}]}`, refused: true},
		{name: "write", args: `{"path":"pipe","content":"two\n"}`, refused: true},
		{name: "grep", args: `{"pattern":"one"}`, refused: false},
		{name: "edit", args: `{"path":"notes.txt","edits":[{"oldText":"one","newText":"two"}]}`, refused: false},
		{name: "write", args: `{"path":"more/notes.txt","content":"three\n"}`, refused: false},
		{name: "read", args: `{"path":"notes.txt"}`, refused: false},
	} {
		text, err := "", error(nil)
		done := make(chan struct{})
		go func() {
			defer close(done)
			text, err = harnessRunFileTool(t, tools[test.name], workspace, test.args)
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Errorf("%s waits for the pipe's other end", test.name)
			for waiting := true; waiting; {
				// both ends at once let the tool go on
				if file, err := os.OpenFile(pipe, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
					file.Close()
				}
				select {
				case <-done:
					waiting = false
				case <-time.After(10 * time.Millisecond):
				}
			}
			continue
		}
		if test.refused && (err == nil || !strings.Contains(err.Error(), "pipe is not a file")) || !test.refused && err != nil {
			t.Errorf("%s %s: %q, %v", test.name, test.args, text, err)
		}
	}
	for name, want := range map[string]string{"notes.txt": "two\n", "more/notes.txt": "three\n"} {
		if data, _, err := workspace.ReadFile(name, 1024); err != nil || string(data) != want {
			t.Errorf("%s holds %q, %v", name, data, err)
		}
	}
	if info, err := os.Lstat(pipe); err != nil || info.Mode().Type() != os.ModeNamedPipe {
		t.Errorf("the pipe is %v, %v", info, err)
	}
}
