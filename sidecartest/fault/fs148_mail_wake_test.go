//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-148 on paired islands. The receiver's SMTP session deposits new mail, ingest wakes a sleeping
// peer through the island's storage push and the peer asks the receiver for changes and unread mail.
// The test stands in for the API and the vendor push between the two devices.

package fault

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Only the paired reader receives a wake. Its first read after the wake goes to the receiver.
func TestFs148MailWakeOnThePairedIsland(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world, alias, _ := newFs148MailWorld(t, net)
	ctx := world.Context()
	d := world.Receiver
	e := world.Device("E")
	u := world.Device("U")
	world.Pair(d, e)
	settings := sidecar.DefaultSidecarStorageSettings()
	batch := settings.Hints.WakeBatchInterval
	calls := make(chan []*sidecar.SidecarHintItem, 1)
	store, err := sidecar.NewStorageWake(ctx, &sidecar.StorageWakeArgs{
		Clock:        world.Net.Clock(),
		Settings:     settings,
		OwnSidecarId: d.SidecarId,
		Send: func(ctx context.Context, items []*sidecar.SidecarHintItem) ([]*sidecar.SidecarHintItemResult, error) {
			select {
			case calls <- items:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			results := make([]*sidecar.SidecarHintItemResult, len(items))
			for i := range results {
				results[i] = &sidecar.SidecarHintItemResult{Status: 200}
			}
			return results, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	push := sidecar.NewStorageWakePush(d.Island.Service().Push(), store, settings)
	message, err := sidecar.MailRemoteTestWake(ctx, d.Mail, d.Island.PairedPeers, push)
	if err != nil {
		t.Fatal(err)
	}

	mail := world.M8
	mail.SyncReceiver()
	if reply := mail.Send(alias.Address, "Second", "Only the reader sees this."); !reply.Is(250) {
		t.Fatalf("delivery: %s", reply)
	}
	ingestor := mail.Mail.Ingestor(mail.OwnerEvs, mail.Owner.SidecarId, message, nil)
	waits := world.TimersAfter(batch)
	if _, err := ingestor.Ingest(ctx); err != nil {
		t.Fatal(err)
	}
	world.AwaitTimers(batch, waits+1)
	world.Pairing.Advance(batch)
	step, cancel := context.WithTimeout(ctx, mail.Mail.Settings().StepTimeout)
	defer cancel()
	select {
	case items := <-calls:
		if len(items) != 1 || items[0].SidecarId != e.SidecarId() || items[0].Topic != sidecar.PushTopicEvs(mail.MailboxId) ||
			items[0].Kind != sidecar.SidecarHintKindEvsHeadChanged || items[0].Version == "" {
			t.Fatalf("unexpected wake batch: %+v", items)
		}
	case <-step.Done():
		t.Fatal("no wake for the paired device")
	}

	read, err := e.Mail.WakeRemote(ctx)
	if err != nil || !read.Remote || world.RouteCallCount(e, sidecar.MailRemoteCallChanges) != 1 {
		t.Fatalf("paired reader: %+v, %v", read, err)
	}
	unread, err := e.Mail.Unread(ctx)
	if err != nil || unread.Inboxes != 2 || unread.NewestId == "" || world.RouteCallCount(e, sidecar.MailRemoteCallUnread) != 1 {
		t.Fatalf("inbox after the wake: %+v, %v", unread, err)
	}
	_, err = u.Mail.WakeRemote(ctx)
	fs148MailOnReceiver(t, world, "unpaired reader", err)
	if len(world.RouteCalls(u)) != 0 {
		t.Fatal("an unpaired device reached the receiver")
	}
}
