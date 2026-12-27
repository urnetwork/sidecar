//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

// Which generation of a repo's key a member's replica stands on, for the tests outside this package that wait until a
// key was changed (cli's vault tests). Reads alone, as every use of the key does.

package sidecar

import (
	"context"
)

// The number of the newest key of repoId that this replica holds, which it asks gkm for.
func (self *MemberReplica) RepoGenerationForTest(ctx context.Context, repoId Id) (uint64, error) {
	key, err := self.group.CurrentRepoKey(ctx, repoId)
	if err != nil {
		return 0, err
	}
	return key.Generation(), nil
}
