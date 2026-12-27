//go:build !sidecar_http && !ios_extension

// A bridge for the directory's external tests (takeout_directory_test.go): what a takeout takes for the Team's.

package sidecar

import (
	"context"
)

// The titles of the repositories that client's directory shows, as a takeout asks for them.
func TakeoutShownForTest(ctx context.Context, client *DirectoryClient) (map[Id]string, error) {
	return takeoutShownBy(ctx, client)
}
