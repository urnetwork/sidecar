//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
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
		return &harnessUnparsedError{path: held, err: err}
	}
	return nil
}

// A change refused because the file would not parse after it. The model reads the parser's own words.
type harnessUnparsedError struct {
	// The file in the workspace's own form.
	path string
	err  error
}

// Keeps with a failed call's result the file that a parse gate refused to change, if that is why it failed.
func (self *harnessCallResult) noteUnparsed(err error) {
	if unparsed := (*harnessUnparsedError)(nil); errors.As(err, &unparsed) {
		self.unparsedPath = unparsed.path
	}
}

// The parser's words alone.
func (self *harnessUnparsedError) Error() string { return self.err.Error() }

// The parser's error.
func (self *harnessUnparsedError) Unwrap() error { return self.err }
