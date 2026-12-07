package main

// urStorageEngines (storage_engines.go) over a real storage service on this system's disk: the service opens with
// the local evs and gkm, which register their maintenance jobs on the store's tasks and take the local write order as
// the host's budget, and closes cleanly; a host no storage service filled is refused.

import (
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

func TestStorageEnginesOpenAndCloseAHeldStore(t *testing.T) {
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId:      sidecar.Id(connect.NewId()),
		StateDirectory: t.TempDir(),
		Engines:        urStorageEngines,
	})
	if err != nil {
		t.Fatal(err)
	}
	if service.Host().Budget == nil {
		t.Fatal("the engines set no write order")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStorageEnginesRefuseAHostNoServiceFilled(t *testing.T) {
	if _, _, err := urStorageEngines(&sidecar.ServiceHost{}); err == nil {
		t.Fatal("engines built over a bare host")
	}
}
