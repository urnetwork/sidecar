//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"os"
	"path/filepath"
	"testing"
)

// A desktop's instance says from its file alone whether it has a network or still erases one, and none for a network it was
// never in, an instance that never ran and a state it can't read. Nothing is made or written.
func TestAnInstanceSaysWhichNetworksItKeepsWithoutOpening(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "XDG_STATE_HOME", "LOCALAPPDATA", "USERPROFILE"} {
		t.Setenv(name, home)
	}
	const name = "kept-network"
	directory, err := SidecarStateDirectory(name)
	if err != nil {
		t.Fatal(err)
	}
	keeps := func(networkId Id, want bool) {
		t.Helper()
		if kept, err := SidecarInstanceKeepsNetwork(name, networkId); err != nil || kept != want {
			t.Fatalf("kept %t, %v", kept, err)
		}
	}
	keeps(testNetworkId, false)
	if _, err := os.Lstat(directory); !os.IsNotExist(err) {
		t.Fatalf("the question made the state: %v", err)
	}

	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	backend, err := newSidecarOsBackend(directory, syncOsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	erasingId := NewId()
	instance.operationLock.Lock()
	err = instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.ErasingNetworks = append(document.ErasingNetworks, sidecarErasingNetwork{NetworkId: erasingId})
		return nil
	})
	instance.operationLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, stateJsonPath)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	keeps(testNetworkId, true)
	keeps(erasingId, true)
	keeps(NewId(), false)
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatalf("the question wrote the state: %v", err)
	}

	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if kept, err := SidecarInstanceKeepsNetwork(name, testNetworkId); err == nil || kept {
		t.Fatalf("a state that can't be read: %t, %v", kept, err)
	}
}
