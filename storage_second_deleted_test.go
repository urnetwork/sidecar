//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person's second device goes over to the network's storage and its own store goes: the question before that names what
// was deleted there and can still be restored, and nothing that can't be any more.
func TestASecondDevicesQuestionNamesWhatWasDeletedThere(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	own := world.home
	notesId, draftsId := own.createGeneralRepo("the laptop's notes"), own.createGeneralRepo("the laptop's drafts")
	own.createGeneralRepo("the laptop's photos")
	for repoId, now := range map[Id]bool{notesId: false, draftsId: true} {
		own.mustPost(own.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
			Header: own.header(), RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(), Now: now,
		})
	}
	instance, _, _ := enrolledInstance(t)
	mover := &storageTeamMover{sidecar: newTestStorageSidecar(t, instance, world.laptop.sidecarId)}
	look := &storageMergeLook{ownId: world.laptop.sidecarId, own: own.log.State(), hosted: world.hosted.log.State()}
	migration, asked := &SidecarMigration{}, time.UnixMilli(own.timeMs)
	for _, c := range []struct {
		when time.Time
		want []string
	}{
		{when: asked, want: []string{notesId.String()[:8]}},
		{when: asked.Add(DefaultAclAccessLogSettings().RepoRestoreWindow + time.Hour), want: []string{}},
	} {
		if err := mover.nameReconnects(migration, look, c.when); err != nil || !slices.Equal(migration.TrashNames, c.want) {
			t.Errorf("%s after the deletion the question names %v, not %v: %v", c.when.Sub(asked), migration.TrashNames, c.want, err)
		}
	}
}
