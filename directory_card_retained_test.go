//go:build !sidecar_http

package sidecar_test

// The directory on a log that starts after its cards were signed.

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A phone opens the directory on a log that starts at its newest base, after its owner's computers signed their cards:
// each card of a signer that stands today shows and alarms about no one, and one of a signer that stands no longer is
// hidden, and as quietly, since its pin was not judged.
func TestDirectoryCardFromBeforeTheReadersLog(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	aMember, bMember := sidecar.NewId(), sidecar.NewId()
	a := world.memberWriter(aMember)
	b := world.memberWriter(bMember)
	world.publish()
	now := world.clock.Now().UnixMilli()
	pin := world.directoryAuth.Tip().Pin()
	world.putFile(a.sidecarId, sidecar.DirectoryCardPath(a.sidecarId),
		world.cardContent(a, a.sidecarId, 1, pin, testRunItem(a.sidecarId, &aMember, sidecar.NewId(), 1, now)), pin)
	world.putFile(b.sidecarId, sidecar.DirectoryCardPath(b.sidecarId),
		world.cardContent(b, b.sidecarId, 1, pin, testRunItem(b.sidecarId, &bMember, sidecar.NewId(), 1, now)), pin)
	world.directoryFixture.Sidecars[b.sidecarId].SuspendedAt = pin.GetVersion() + 1
	world.publish()
	world.directoryAuth.RetainFrom(pin.GetVersion() + 1)
	world.recordAuth.RetainFrom(pin.GetVersion() + 1)

	reader := world.reader(nil)
	reader.mustSync(t)
	if shown := testItemsOf(t, reader, a.sidecarId); len(shown) != 1 {
		t.Errorf("a standing signer's card from before the log: %d items show", len(shown))
	}
	if shown := testItemsOf(t, reader, b.sidecarId); len(shown) != 0 {
		t.Errorf("a suspended signer's card from before the log: %d items show", len(shown))
	}
	if reasons := reader.alarmReasons(); len(reasons) != 0 {
		t.Errorf("cards that could not be judged where they were made raised %v", reasons)
	}
}
