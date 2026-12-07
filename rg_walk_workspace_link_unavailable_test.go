//go:build (unix || windows) && !darwin && !linux && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"testing"
)

// The unavailable leg rejects opt-in link modes before a file or metadata visitor runs.
func TestRgWalkWorkspaceRootedLinksUnavailable(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"data": "needle\n"})
	for _, mode := range []rgWalkLinkMode{rgWalkLinksExplicit, rgWalkLinksAll} {
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{"data"}, rgWalkOptions{
			NoIgnore: true, LinkMode: mode, Filter: func(candidate rgWalkCandidate) bool {
				t.Errorf("unexpected candidate %+v", candidate)
				return false
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("unexpected file %s", file.DisplayPath)
			return false
		}, nil)
		if !errors.Is(err, errRgWalkLinksUnsupported) || result != (rgWalkResult{}) {
			t.Errorf("link mode %d: result %+v, %v", mode, result, err)
		}
	}
}

// Directory open probes fail closed where the no-follow provider is unavailable.
func TestRgWalkWorkspaceTerminalDirectoryProbeUnavailable(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"directory/file": "needle\n"})
	result, err := rgWalkWorkspace(t.Context(), workspace, []string{"directory"}, rgWalkOptions{
		FilesOnly: true, ProbeDirectoryOperands: true,
		Filter: func(candidate rgWalkCandidate) bool {
			t.Errorf("unexpected candidate %+v", candidate)
			return false
		},
	}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		t.Errorf("unexpected file %s", file.DisplayPath)
		return false
	}, nil)
	if !errors.Is(err, errRgWalkDirectoryProbeUnsupported) || result != (rgWalkResult{}) {
		t.Errorf("result %+v, %v", result, err)
	}
}
