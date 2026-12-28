//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "context"

// The search that a person asks for, for a test outside the package.
func SessionSearchForPersonForTest(ctx context.Context, storage *SessionStorage, filter *SessionSearchFilter) (*SessionSearchResult, error) {
	result, _, err := storage.searchForPerson(ctx, filter, nil)
	return result, err
}
