//go:build !js && !ios_extension && !sidecar_http

package sidecar

// gkm's reads of a device's generations beside another reader of the keychain (keys_keychain_read_test.go), over the
// client that those builds leave out.

import (
	"errors"
	"testing"
)

// Each step of an agent's turn asks for its repo's key, which gkm's client reads from the keychain. One agent's read
// held at the medium lets another agent have its key.
func TestGkmAnAgentsKeyPassesAnotherAgentsRead(t *testing.T) {
	world := newKeychainReadWorld(t)
	signer := newGkmTestSigner("sponsor")
	client := newGkmRecordsTestClient(t, world.instance, signer, &gkmClientRecordsTestApi{}, false)
	key := func(repoId Id) <-chan error {
		ended := make(chan error, 1)
		go func() {
			key, err := client.RepoKey(t.Context(), repoId, 1)
			if err == nil && key.RepoId() != repoId {
				err = errors.New("another repo's key")
			}
			ended <- err
		}()
		return ended
	}
	repoIds := []Id{gkmTestId("agent a's repo"), gkmTestId("agent b's repo")}
	for index, repoId := range repoIds {
		first, rotate, err := NewGkmFirstGeneration(repoId, gkmTestId([]string{"group a", "group b"}[index]), gkmTestArgs(GkmCauseRequest))
		if err != nil {
			t.Fatal(err)
		}
		if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: gkmTestGeneration(t, signer, rotate), key: first}); err != nil {
			t.Fatal(err)
		}
		if err := <-key(repoId); err != nil {
			t.Fatal(err)
		}
	}
	held := world.gate.hold(t, keychainReadGateRead)
	first := key(repoIds[0])
	<-held.entered
	if err := requireKeychainReadPasses(t, "another agent's key", key(repoIds[1])); err != nil {
		t.Fatal(err)
	}
	held.letGo()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}
