package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Only a deletion that no restore undoes costs a repo its keys here: not one within its 7 days, whatever this device's clock says.
func TestOnlyADeletionForGoodForgetsARepo(t *testing.T) {
	for _, c := range []struct {
		name     string
		repo     *protocol.AclRepo
		shredded bool
	}{
		{name: "a repo this state doesn't hold"},
		{name: "a repo that stands", repo: &protocol.AclRepo{}},
		{name: "deleted, restorable", repo: &protocol.AclRepo{Deletion: &protocol.AclRepoDeletionRow{DeletedAt: 7, DeletedTimeMs: 1}}},
		{name: "deleted and restored", repo: &protocol.AclRepo{Deletion: &protocol.AclRepoDeletionRow{DeletedAt: 7, RestoredAt: 9}}},
		{name: "deleted for good", repo: &protocol.AclRepo{Deletion: &protocol.AclRepoDeletionRow{DeletedAt: 7, Now: true}}, shredded: true},
	} {
		if gkmRepoShredded(c.repo) != c.shredded {
			t.Errorf("%s: %t", c.name, !c.shredded)
		}
	}
}
