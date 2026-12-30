//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"runtime"
	"testing"
	"time"
)

// A script that changes a file which a tool is writing, in the real shell, which registers itself in a program that has it
// (package scriptevs). Each takes the path's lock first and the links' lock second. The other way round, a script would keep
// the links while it waits for the path, and the write the path while it waits for the links, for ever.
func RunScriptBesideAWriteForTest(t *testing.T) {
	t.Helper()
	const limit = 30 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	script := harnessScriptWorkspace(ctx, workspace)
	ended := make(chan error, 1)
	wrote := make(chan error, 1)
	if err := workspace.withMutation("a.md", func() error {
		go func() {
			end, err := harnessShell.RunScript(ctx, &HarnessScript{
				Text: "echo script > /tmp/a.md", Workspace: script, Now: time.Now, Timeout: limit, OutputByteCount: 1000,
				Files: func(_ context.Context, _ string, _ any, result any) error {
					return json.Unmarshal([]byte("{}"), result)
				},
			})
			if err == nil && (end.Status != 0 || end.Stderr != "") {
				t.Errorf("the script ended %+v", end)
			}
			ended <- err
		}()
		// from here on it waits for the path, or has got no further than that
		for !script.wrote.Load() {
			if err := ctx.Err(); err != nil {
				return err
			}
			runtime.Gosched()
		}
		if !workspace.linksLock.TryLock() {
			t.Error("a script keeps the links while it waits for a path")
			return nil
		}
		workspace.linksLock.Unlock()
		go func() { wrote <- workspace.writeWithMutation("a.md", []byte("write\n")) }()
		select {
		case err := <-wrote:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}); err != nil {
		t.Fatalf("the write: %v", err)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("the script: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the script didn't end")
	}
	if data, _, err := workspace.ReadFile("a.md", 100); err != nil || string(data) != "script\n" {
		t.Errorf("the file holds %q, %v", data, err)
	}
}
