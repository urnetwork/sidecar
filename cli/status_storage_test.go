// ur status's storage line (status_storage.go): the mode and holder, full and the queue count where they show, and
// nothing when the daemon answers no storage state.

package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusStorageLine(t *testing.T) {
	indexerId := sidecar.NewId()
	for want, state := range map[string]*sidecar.DaemonStorageState{
		"storage:    hosted":                                         {Mode: "hosted"},
		"storage:    hosted, 3 changes waiting":                      {Mode: "hosted", Queued: 3},
		"storage:    island on this device (desk)":                   {Mode: "island", Holder: "desk", HolderThis: true},
		"storage:    network on indexer, full, 12 changes waiting":   {Mode: "network", Holder: "indexer", HolderId: &indexerId, HolderReachable: true, Full: true, Queued: 12},
		"storage:    network on indexer":                             {Mode: "network", Holder: "indexer", HolderId: &indexerId, HolderReachable: true},
		"storage:    network on indexer, offline":                    {Mode: "network", Holder: "indexer", HolderId: &indexerId},
		"storage:    network on " + indexerId.String() + ", offline": {Mode: "network", HolderId: &indexerId},
		// one that nobody asked yet, as while the daemon starts
		"storage:    network on desk": {Mode: "network", Holder: "desk", HolderId: &indexerId, HolderUnasked: true},
		// nobody known to be away: a device that waits for its approval, and one that read no holder yet
		"storage:    island on a device not known yet":  {Mode: "island"},
		"storage:    network on a device not known yet": {Mode: "network"},
		"storage:    island on this device (desk), not open: this device's disk is full. Make room, and it opens by itself": {
			Mode: "island", Holder: "desk", HolderThis: true, NotOpen: sidecar.StorageNotOpenDiskFull,
		},
		"storage:    network on this device (nas), not open: opening it failed, which is tried again: the daemon's log says why": {
			Mode: "network", Holder: "nas", HolderThis: true, NotOpen: sidecar.StorageNotOpenAgain,
		},
		"storage:    hosted\n            the storage on this device, in use until it has moved, is not open: this device's disk is full. Make room, and it opens by itself": {
			Mode: "hosted", NotOpen: sidecar.StorageNotOpenDiskFull,
		},
		"storage:    island on this device\n            notes: its branches are coming over from the storage that left this device, and its other changes wait for them": {
			Mode: "island", HolderThis: true, MovingRepo: "notes", MovingWait: sidecar.StorageMovingNow,
		},
		"storage:    island on this device\n            notes waits, with all its changes: git fetched its branches for a long time and then said nothing new. That is tried again, with more time": {
			Mode: "island", HolderThis: true, MovingRepo: "notes", MovingWait: sidecar.StorageMovingSlow,
		},
		"storage:    network on nas\n            report.md in notes was not saved (REPO_DELETED), and this device does not try again: make the change again where it is still needed": {
			Mode: "network", Holder: "nas", HolderReachable: true, Refused: 1, RefusedRepo: "notes", RefusedPath: "report.md", RefusedCode: "REPO_DELETED",
		},
		// while this device changes over to that store, which is no lost connection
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
