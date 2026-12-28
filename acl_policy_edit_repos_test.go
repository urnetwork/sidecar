//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"

	"github.com/urnetwork/connect"
)

// The review of a change of the policy names each repo whose readers it moves once, and no more of them than a page can hold.
func TestAclPolicyEditNamesTheReposItMoves(t *testing.T) {
	first, second := Id{1}, Id{2}
	repos := aclPolicyEditRepos(&AclSavePreview{
		Readers: []AclSaveReaderChange{{RepoId: second, Added: []Id{{9}, {8}}}, {RepoId: first, Removed: []Id{{9}}}},
	})
	connect.AssertEqual(t, repos, []*AclPolicyEditRepo{
		{RepoId: second, AddedCount: 2}, {RepoId: first, RemovedCount: 1},
	})
	connect.AssertEqual(t, len(aclPolicyEditRepos(&AclSavePreview{})), 0)
	many := &AclSavePreview{}
	for i := range aclPolicyEditMaxRepoCount + 1 {
		many.Readers = append(many.Readers, AclSaveReaderChange{RepoId: Id{byte(i), byte(i >> 8), 1}, Added: []Id{{9}}})
	}
	connect.AssertEqual(t, len(aclPolicyEditRepos(many)), aclPolicyEditMaxRepoCount)
}
