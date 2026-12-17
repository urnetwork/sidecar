//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"strings"
)

// Parse the proposed contents before a mutation. Weak runs may leave intermediate syntax incomplete.
// This gate has no filesystem or process access and cannot change the outcome checks at delivery.
func harnessFileSyntax(ctx context.Context, path, contents string) error {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || !call.parseGates {
		return nil
	}
	switch {
	case strings.HasSuffix(path, ".go"):
		_, err := parser.ParseFile(token.NewFileSet(), path, contents, parser.SkipObjectResolution)
		return err
	case strings.HasSuffix(path, ".json"):
		if !json.Valid([]byte(contents)) {
			return errors.New("the proposed file is not valid JSON")
		}
	}
	return nil
}
