//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A shared Git branch, a FILE ref and an authenticated transport on the same Community holder.
func evsGitQueueWriter(t *testing.T, publisher *evsTestPublisher) *evsQueueTestWriter {
	t.Helper()
	writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
		holderId: evsTestId("ordered holder"), genesis: [32]byte{1},
		next: &evsTestTransport{handler: publisher.writer.server},
	}}
	writer.world.otherRef([]byte("files")).mode = protocol.EvsRefMode_EVS_REF_FILE
	writer.hold(t)
	return writer
}

func evsGitQueueFile(t *testing.T, writer *evsQueueTestWriter) (*EvsWriteResult, error) {
	t.Helper()
	return writer.writeWith(t, "entry.txt", []byte("file"), func(args *EvsWriteArgs) { args.RefName = []byte("files") })
}

// A queued WriteAtTip is a pending Git outcome until its signed version is readable. Repeating the same
// request while the older FILE waits must neither claim a remote commit nor admit a duplicate local edit.
func TestEvsQueueWriteAtTipBehindFile(t *testing.T) {
	ctx := t.Context()
	tip := newEvsTestTipWriter(t)
	tip.land(map[string]string{"start.txt": "start"})
	writer := evsGitQueueWriter(t, tip.publisher)
	writer.server.know("tip.txt")
	writer.holder.goAway()
	file, err := evsGitQueueFile(t, writer)
	if err != nil || file == nil || file.Queued == nil {
		t.Fatalf("queue FILE: %+v, %v", file, err)
	}
	writer.holder.comeBack()
	for i := 0; i < 2; i++ {
		result, err := tip.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{
			Path: "tip.txt", Content: strings.NewReader("tip"), AgentLabel: "agent one", Message: "new file",
		})
		if result != nil || !errors.Is(err, ErrEvsGitOutcomePending) || writer.holder.pushCount() != 0 {
			t.Fatalf("WriteAtTip try %d: %+v, %v, holder posts %d", i, result, err, writer.holder.pushCount())
		}
	}
	client := writer.test.client
	if entries, err := client.QueueWaiting(true); err != nil || len(entries) != 2 ||
		entries[0].QueueId != file.Queued.QueueId || entries[1].Kind != EvsQueueKindGit {
		t.Fatalf("pending changes: %+v, %v", entries, err)
	}
	local, _ := tip.main()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, file.Queued.QueueId)
	device := newEvsTestDevice(t, tip.publisher, "checking device")
	device.replay("main")
	if !evsOidEqual(device.local("refs/heads/main"), local) || writer.holder.pushCount() != 2 || client.QueueCount() != 0 {
		t.Fatal("the two edits did not commit once each")
	}
}

// A FILE arriving after an unanswered foreground Git attempt must wait for the exact attempt to resolve.
func TestEvsQueueFileWaitsForUnansweredForegroundGit(t *testing.T) {
	ctx := t.Context()
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := evsGitQueueWriter(t, publisher)
	dir := receiver.clone()
	receiver.commit(dir, map[string]string{"edit.txt": "A"})
	evsLocalReceiveKillHook = func(point string) error {
		if point == "publish.sent" {
			return errors.New("lost foreground attempt")
		}
		return nil
	}
	output, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main")
	evsLocalReceiveKillHook = nil
	if ok || !strings.Contains(output, "remote outcome pending") {
		t.Fatalf("interrupted Git attempt: %t, %s", ok, output)
	}
	file, err := evsGitQueueFile(t, writer)
	if err != nil || file == nil || file.Queued == nil || writer.holder.pushCount() != 0 {
		t.Fatalf("FILE passed a signed pending Git attempt: %+v, %v, %d posts", file, err, writer.holder.pushCount())
	}
	client := writer.test.client
	if err := client.DeliverQueue(ctx); !errors.Is(err, errEvsQueuePending) || writer.holder.pushCount() != 0 {
		t.Fatalf("delivery before expiry: %v, %d posts", err, writer.holder.pushCount())
	}
	writer.test.clock.advance(time.Hour)
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, file.Queued.QueueId)
	if receiver.headVersion("main") != 0 || receiver.local("refs/heads/main") != nil || writer.holder.pushCount() != 1 {
		t.Fatal("an unanswered shared push was treated as a local acceptance")
	}
}
