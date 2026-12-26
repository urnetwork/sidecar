//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
)

// Parse the proposed contents before a mutation. Weak runs may leave intermediate syntax incomplete.
// This gate has no filesystem or process access and cannot change the outcome checks at delivery.
func harnessFileSyntax(ctx context.Context, path, contents string) error {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || !call.parseGates {
		return nil
	}
	if _, err := harnessParseFile(path, []byte(strings.TrimPrefix(contents, "\uFEFF"))); err != nil {
		held, _ := harnessWorkspacePath(path)
		refused := &harnessUnparsedError{path: held, err: err}
		if workspace, err := harnessCallWorkspace(ctx); err == nil {
			if stands, _, err := workspace.ReadFile(held, workspace.CapByteCount()); err == nil {
				refused.over = harnessRefusedDigest(stands)
			}
		}
		return refused
	}
	return nil
}

// A change refused because the file would not parse after it. The model reads the parser's own words.
type harnessUnparsedError struct {
	// The file in the workspace's own form.
	path string
	// The digest of the file that stands there, which the refusal left as it was, empty for none.
	over string
	err  error
}

// What tells whether a file still stands as it was when a change of it was refused.
func harnessRefusedDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return string(digest[:])
}

// Keeps with a failed call's result the file that a parse gate refused to change, if that is why it failed.
func (self *harnessCallResult) noteUnparsed(err error) {
	if unparsed := (*harnessUnparsedError)(nil); errors.As(err, &unparsed) {
		self.unparsedPath, self.unparsedOver = unparsed.path, unparsed.over
	}
}

// The parser's words alone.
func (self *harnessUnparsedError) Error() string { return self.err.Error() }

// The parser's error.
func (self *harnessUnparsedError) Unwrap() error { return self.err }
