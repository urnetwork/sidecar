//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

// The wakes of storage_backend_wake_test.go through the storage service itself, whose test world needs the test hooks.

import (
	"context"
	"net"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The store's service tells a stream its device closed from one that failed under it, whose last hint goes to api.
func TestStorageServiceWakesForAStreamThatFailed(t *testing.T) {
	for _, closed := range []bool{true, false} {
		api := &storageWakeTestApi{}
		world := storageWakeTestNew(t, api, nil)
		served := newStorageServiceTestWorld()
		service := served.open(t, &storageServiceTestEngines{})
		push := sidecar.NewStorageWakePush(service.Push(), world.wake, nil)
		peer := served.ownPeer()
		client, server := net.Pipe()
		defer client.Close()
		done := make(chan error, 1)
		go func() { done <- service.ServeStream(t.Context(), server, peer) }()
		header := sidecar.StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HINTS)
		if _, err := client.Write(header[:]); err != nil {
			t.Fatal(err)
		}
		reader := sidecar.NewStorageHintReader(client, 64*1024)
		next := func() *sidecar.StorageHintFrame {
			t.Helper()
			frame, err := reader.Next()
			if err != nil {
				t.Fatal(err)
			}
			return frame
		}
		for !next().Reset.GetComplete() {
		}
		topic := sidecar.PushTopicEvs(sidecar.NewId())
		if err := push.HintEvs(t.Context(), []connect.Id{connect.Id(peer.ClientId)}, storageTestHint(topic, 7, ""),
			map[sidecar.Id]sidecar.Id{peer.ClientId: peer.SidecarId}, func(context.Context, sidecar.Id, sidecar.Id) bool { return true }); err != nil {
			t.Fatal(err)
		}
		served.clock.Advance(sidecar.DefaultSidecarStorageSettings().Hints.CoalesceInterval)
		if frame := next(); frame.Hint.GetTopic() != topic {
			t.Fatalf("the stream carries %+v", frame)
		}
		if closed {
			client.Close()
		} else {
			// as the socket's end does once the peer was silent too long
			server.Close()
		}
		if err := <-done; err == nil {
			t.Fatal("the stream ended without an error")
		}
		if stats, _ := world.wake.Stats(); (stats.PendingCount == 0) != closed {
			t.Errorf("a stream its device closed (%t) left %d wakes waiting", closed, stats.PendingCount)
		}
	}
}
