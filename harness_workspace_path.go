//go:build !ios_extension && !sidecar_http

// What every leg's workspace holds a path to (DESIGN-COMPUTE §7.5, D-HARN-13, IC-7): the form rules, the cap's and
// lifetime's refusals and the errors a model may read, shared by the desktop's and phone's temp directory
// (harness_workspace.go) and the browser's memory (harness_workspace_memory.go), so a path one leg refuses every leg
// refuses, by the same rule and in the same words.

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"
)

var (
	// A path the workspace refuses: its message names the rule, never a host path.
	ErrHarnessWorkspacePath = errors.New("the path is outside the workspace or names .git")
	// A write past the workspace's cap, refused before it landed.
	ErrHarnessWorkspaceFull = errors.New("the write would pass the workspace's cap")
	// The workspace was removed with its run.
	ErrHarnessWorkspaceRemoved = errors.New("the workspace was removed with its run")
)

// What the name of an agent's workspace folder begins with, where it has a folder.
const harnessWorkspacePrefix = "ur-harness-"

// What a workspace is made with.
type harnessWorkspaceArgs struct {
	volume harnessVolumeObserver
	// The directory the workspace is made in: the OS temp directory on desktops, the app's cache directory on phones;
	// unread in the browser, whose workspace is memory.
	Parent string
	// The Harness clock for file and directory publication times. Nil selects real time.
	Clock Clock
	// The most it may hold, files and worktrees together.
	CapByteCount int64
	// How often a directory's count and names read its whole tree again; non-positive never does by time. Unread in
	// the browser, where nothing writes behind the workspace.
	RecountInterval time.Duration
}

// A path held to its form, as the root names it: its components joined by /, "." for the root itself. Refuses `..`,
// an absolute host path, a drive letter, a UNC path, a colon and every .git spelling, by the rule, never echoing a host
// path. Both / and \ separate components on every host.
func harnessWorkspacePath(name string) (string, error) {
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("%w: a NUL in the path", ErrHarnessWorkspacePath)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") || strings.HasPrefix(name, "~") {
		return "", fmt.Errorf("%w: an absolute path; paths are relative to the workspace", ErrHarnessWorkspacePath)
	}
	components := strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' })
	kept := []string{}
	for _, component := range components {
		switch {
		case component == ".":
			continue
		case component == "..":
			return "", fmt.Errorf("%w: a .. component", ErrHarnessWorkspacePath)
		case strings.ContainsRune(component, ':'):
			return "", fmt.Errorf("%w: a colon, a drive letter or a stream", ErrHarnessWorkspacePath)
		case harnessGitPathComponent(component):
			return "", fmt.Errorf("%w: a .git component, which only git writes", ErrHarnessWorkspacePath)
		}
		kept = append(kept, component)
	}
	if len(kept) == 0 {
		return ".", nil
	}
	return strings.Join(kept, "/"), nil
}

// err with any host path an os error names taken out, so a model never reads where the workspace is.
func harnessWorkspaceError(err error) error {
	if err == nil {
		return nil
	}
	pathError := &fs.PathError{}
	if errors.As(err, &pathError) {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%w: not found", fs.ErrNotExist)
		case errors.Is(err, fs.ErrPermission):
			return fmt.Errorf("%w: not permitted", fs.ErrPermission)
		}
		return fmt.Errorf("%s: %w", pathError.Op, pathError.Err)
	}
	return err
}
