//go:build !js && !ios_extension && !sidecar_http

package sidecar

// The daemon's two directory runners over one evs client.

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The daemon's two directory runners are built over the client whose hooks and parts they take: each answers, and
// answers the same one again.
func TestSidecarDirectoryRunnersStand(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := &Sidecar{instance: instance, settings: validSidecarSettings()}
	networkId := testNetworkId
	sidecar.networkId = &networkId
	sidecar.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), IdentityPublicKey: make([]byte, bridge.SigningPublicKeySize)}
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			runner, err := sidecar.DirectoryErasureRunner()
			if err != nil {
				return err
			}
			removal, err := sidecar.DirectoryRemoval()
			if err != nil {
				return err
			}
			if again, err := sidecar.DirectoryErasureRunner(); err != nil || again != runner {
				return errors.Join(errors.New("a second erasure runner"), err)
			}
			if again, err := sidecar.DirectoryRemoval(); err != nil || again != removal {
				return errors.Join(errors.New("a second removal cleanup"), err)
			}
			return nil
		}()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a runner waits for the lock its own build holds")
	}
}
