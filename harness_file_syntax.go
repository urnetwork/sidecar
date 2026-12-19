//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"strings"
)

// Parse the proposed contents before a mutation. Weak runs may leave intermediate syntax incomplete.
// This gate has no filesystem or process access and cannot change the outcome checks at delivery.
func harnessFileSyntax(ctx context.Context, path, contents string) error {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || !call.parseGates {
		return nil
	}
	_, err := harnessParseFile(path, []byte(strings.TrimPrefix(contents, "\uFEFF")))
	return err
}
