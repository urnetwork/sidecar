//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

var errEvsTestLost = errors.New("the process is gone")

// A store whose process is gone after removeCount removals.
type evsTestLosingStore struct {
	SidecarStore
	removeCount int
}

func (self *evsTestLosingStore) Remove(name string) error {
	if self.removeCount == 0 {
		return errEvsTestLost
	}
	self.removeCount -= 1
	return self.SidecarStore.Remove(name)
}

// The way home takes a repo's mirror away once the repo is proven, and compares it again where the process was lost
// before that was recorded. Wherever the loss came, what is left of the mirror isn't gone on with: the next run has it
// whole again.
func TestStorageMigrationMirrorThatWasLeftInPartIsMadeAnew(t *testing.T) {
	_, open := newEvsTestStagedMigration(t)
	mirror := open()
	if _, err := mirror.syncMigration(t.Context()); err != nil {
		t.Fatal(err)
	}
	whole := evsTestMirrorNames(t, mirror)
	for removeCount := range len(whole) {
		leaving := &EvsMirrorStore{repoId: mirror.repoId, store: &evsTestLosingStore{SidecarStore: mirror.store.store, removeCount: removeCount}, migrationReplay: true}
		if err := leaving.Forget(); !errors.Is(err, errEvsTestLost) {
			t.Fatalf("%d of %d files removed: %v", removeCount, len(whole), err)
		}
		mirror = open()
		_, err := mirror.syncMigration(t.Context())
		if names := evsTestMirrorNames(t, mirror); err != nil || !slices.Equal(names, whole) {
			t.Errorf("after %d of %d files were removed, up to %s: %d are held, %v", removeCount, len(whole), whole[max(1, removeCount)-1], len(names), err)
			// the next one begins with a whole mirror
			if err := mirror.store.Forget(); err != nil {
				t.Fatal(err)
			}
			mirror = open()
			if _, err := mirror.syncMigration(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
}
