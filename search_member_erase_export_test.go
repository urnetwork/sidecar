//go:build !sidecar_http && !ios_extension

package sidecar

import "context"

// How far a cache's record of a repo's ERASEs stands.
type SearchErasuresForTest = evsCacheErased

// The hints a member's search cache takes of the repo's ERASEs after done, without those past names.
func SearchErasesAfterForTest(ctx context.Context, client *EvsClient, repoId Id, done SearchErasuresForTest, past map[uint64]bool) (map[uint64]*SearchErase, SearchErasuresForTest, error) {
	return client.Repo(repoId).searchErasesAfter(ctx, done, past)
}
