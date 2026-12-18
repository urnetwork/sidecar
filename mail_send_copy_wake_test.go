//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A conflicted envelope emits the same EVS event a live send watch subscribes to. Delivery needs no timer
// or new or/ entry to wake the original writer.

package sidecar

import "testing"

// The queued envelope's terminal conflict wakes its watch immediately, once for all the paths of the change.
func TestMailSentCopyConflictWakesWatch(t *testing.T) {
	world := newMailSentHolderWorld(t)
	phone := world.writer.otherWriter(t, "phone")
	_, queueId, _ := world.queue()
	watch := world.client.sendWatchState()
	watch.onConflict(SidecarEvent{Kind: SidecarEventEvsConflict, RequestId: &queueId, Path: "other/file"})
	if len(watch.wake) != 0 {
		t.Fatal("an unrelated path woke the send watch")
	}
	world.writer.test.client.args.Emit = watch.onConflict
	if _, err := phone.write(t, MailIndexPath(world.month, 0), testMailSegment(t, 1, 2, world.at)); err != nil {
		t.Fatal(err)
	}
	world.writer.holder.comeBack()
	world.writer.deliverAll(t, 1, false)
	select {
	case <-watch.wake:
	default:
		t.Fatal("a queued copy conflict left the send watch asleep")
	}
	if entry := world.writer.entry(t, queueId); entry.State != EvsQueueConflict {
		t.Fatalf("wake before terminal conflict: %+v", entry)
	}
}
