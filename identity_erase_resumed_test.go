//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"testing"
)

// A phone goes on with a sign-out that the person let leave storage nobody could read. Wherever the app was killed after
// the mark, the network goes, and that storage stays and is listed, also when it goes on once more.
func TestGoingOnWithAnEraseLeavesTheStorageThatWasKept(t *testing.T) {
	for _, at := range []string{"nowhere", "after the mark", "after the store"} {
		world := newTestNetworkEraseWorldOn(t, func(backend *osStoreBackend) SidecarStoreBackend {
			return &testLogoutCutBackend{osStoreBackend: backend, at: at}
		})
		world.installAuthority(t, nil)
		setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown})
		if err := world.sidecar.LogoutWith(t.Context(), testLogoutKeeps); (err == nil) != (at == "nowhere") {
			t.Fatalf("%s: %v", at, err)
		}
		if err := world.sidecar.CloseAndWait(context.Background()); err != nil {
			t.Fatal(err)
		}
		world.instance.Close()
		for range 2 {
			backend, err := NewSidecarOsBackend(world.directory)
			if err != nil {
				t.Fatal(err)
			}
			args := &SidecarInstanceArgs{Backend: backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()}
			if ended, err := ResumeSidecarStateErase(t.Context(), args, t.TempDir(), world.networkId); !ended || err != nil {
				t.Fatalf("%s: %t %v", at, ended, err)
			}
			world.assertStoresAlone(t, true)
		}
		if kept := world.reopen(t, nil).KeptStorage(); len(kept) != 1 || kept[0].NetworkId != world.networkId {
			t.Fatalf("%s: it keeps %+v", at, kept)
		}
	}
}
