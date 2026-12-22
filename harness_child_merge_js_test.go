//go:build js && sidecar_page && !ios_extension && !sidecar_http

// The page can merge an ordinary in-memory checkout. It has no authority
// to publish a native child or report an outcome for that child's tree.
package sidecar

import (
	"errors"
	"testing"
)

// Neither an ordinary merge nor a stale child tip can select a host path.
func TestPageGitChildMergeBoundary(t *testing.T) {
	agent := &harnessAgent{}
	if len(agent.publishBranches(t.Context())) != 0 || len(agent.publishedChildren("repo")) != 0 {
		t.Fatal("a page has no published child checkout")
	}
	agent.checkChildMerge(t.Context(), "ordinary", "repo", nil, DefaultGitSettings(), nil)
	if count, err := agent.checkMergedFiles(t.Context(), "repo", EvsGitOid{}, DefaultGitSettings(), nil); count != 0 || !errors.Is(err, ErrHarnessToolOff) {
		t.Fatalf("unavailable child checkout returned %d checks and %v", count, err)
	}
}
