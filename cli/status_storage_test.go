// ur status's storage line (status_storage.go): the mode and holder, full and the queue count where they show, and
// nothing when the daemon answers no storage state.

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusStorageLine(t *testing.T) {
	indexerId := sidecar.NewId()
	for want, state := range map[string]*sidecar.DaemonStorageState{
		"storage:    hosted":                                       {Mode: "hosted"},
		"storage:    island on this device (desk)":                 {Mode: "island", Holder: "desk", HolderThis: true},
		"storage:    network on indexer, full, 12 changes waiting": {Mode: "network", Holder: "indexer", HolderId: &indexerId, Full: true, Queued: 12},
		"storage:    network on indexer\n            Your storage is moving. Try again in a moment.": {Mode: "network", Holder: "indexer", HolderId: &indexerId, Switching: true},
	} {
		if got := urStatusStorageLine(state); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestUrStatusStoragePrintsTheDaemonsState(t *testing.T) {
	storage := &testUrStorage{reply: testUrStorageIsland()}
	daemon := startTestStorageDaemon(t, storage)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	printUrStatusStorage(context.Background(), cli)
	if stdout.String() != "storage:    island on this device (desk)\n" {
		t.Errorf("line %q", stdout.String())
	}
	// no state, no line
	storage.stateLock.Lock()
	storage.reply = &sidecar.DaemonStorageReply{}
	storage.stateLock.Unlock()
	cli, stdout, _ = newTestUrCli(daemon.socketPath)
	printUrStatusStorage(context.Background(), cli)
	if strings.TrimSpace(stdout.String()) != "" {
		t.Errorf("no state printed %q", stdout.String())
	}
}
