//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"os"
	"path/filepath"
	"testing"
)

// A network's stores at two places are apart: one goes and is counted without the other, a removal cut short or asked for
// again answers nil, and an erase of the network takes both. sidecar.json keeps the place with the record.
func TestAStoreAtAPlaceGoesAlone(t *testing.T) {
	osBackend, err := newSidecarOsBackend(t.TempDir(), syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, osBackend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	networkId, placeId, otherNetworkId := testNetworkId, NewId(), NewId()
	files := map[string]int{
		storePlaceName(networkId, Id{}):      3,
		storePlaceName(networkId, placeId):   5,
		storePlaceName(networkId, NewId()):   7,
		storePlaceName(otherNetworkId, Id{}): 11,
	}
	path := func(name string) string {
		return filepath.Join(osBackend.directory, storeTreeName, name, "seg", "object")
	}
	for name, byteCount := range files {
		if err := os.MkdirAll(filepath.Dir(path(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path(name), make([]byte, byteCount), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if first, second, all := osBackend.networkStoreByteCountAt(networkId, Id{}), osBackend.networkStoreByteCountAt(networkId, placeId),
		osBackend.networkStoresByteCount(networkId); first != 3 || second != 5 || all != 15 {
		t.Fatalf("the sizes %d, %d and %d", first, second, all)
	}
	for range 2 {
		if err := instance.removeStoreAt(networkId, placeId); err != nil {
			t.Fatal(err)
		}
	}
	requireError(t, instance.removeStoreAt(Id{}, placeId), ErrSidecarStoreName)
	for name := range files {
		_, err := os.Stat(path(name))
		if gone := os.IsNotExist(err); gone != (name == storePlaceName(networkId, placeId)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := osBackend.eraseNetworkStores(networkId); err != nil {
		t.Fatal(err)
	}
	if left := osBackend.networkStoresByteCount(networkId); left != 0 || osBackend.networkStoresByteCount(otherNetworkId) != 11 {
		t.Fatalf("%d bytes left after the erase, or another network's went", left)
	}

	document := instance.currentDocument().clone()
	document.NetworkRecords[0].StorePlaceId = placeId
	encoded, err := document.encode()
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeStateDocument(encoded)
	if err != nil || read.NetworkRecords[0] != document.NetworkRecords[0] {
		t.Fatalf("the record read back: %+v, %v", read, err)
	}
}
