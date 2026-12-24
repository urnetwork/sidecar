package storageengines

// The engines over a real storage service on this system's disk: the service opens with
// the local evs and gkm, which register their maintenance jobs on the store's tasks and take the local write order as
// the host's budget, and closes cleanly; a host no storage service filled is refused; and evs takes a local store's
// own routes, on NewLocalEvs's local defaults otherwise.

import (
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

func TestStorageEnginesOpenAndCloseAHeldStore(t *testing.T) {
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId:      sidecar.Id(connect.NewId()),
		StateDirectory: t.TempDir(),
		Engines:        New(nil),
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
	if _, _, err := New(nil)(&sidecar.ServiceHost{}); err == nil {
		t.Fatal("engines built over a bare host")
	}
}

// §11.12's store row: GET /evs/v1/store/objects and /evs/v1/store/object/<key> are a held store's evs's own routes,
// which the service gives evs (sidecar.StorageStoreObjectsRoute), so its evs takes them; without the switch evs answers
// both 404 as a hosted store does.
func TestStorageEnginesTakeTheLocalStoreRoutes(t *testing.T) {
	if !evsSettings(sidecar.DefaultSidecarStorageSettings().MemoryByteCount).Engine.LocalStoreRoutes {
		t.Fatal("a held store's evs refuses its own store routes as a hosted store's would")
	}
}
