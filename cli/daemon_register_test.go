package main

// The control methods of ur's daemon, each registered once in a daemon's life.

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur's daemon registers its methods once, over the daemon and not over a network: a network that comes or goes after
// that registers none, and a daemon started again in the same process has a set of its own. Only a second registration
// on one daemon is refused, which no path of ur's makes (TestE2eUserEnc7's own desk did).
func TestUrDaemonRegistersEachMethodOnce(t *testing.T) {
	register := func(daemon *sidecar.Daemon) error {
		return registerUrDaemonMethods(daemon, "test", &urDaemonNetwork{daemon: daemon}, osKeyStoreKeyFile,
			func() []sidecar.SidecarHostCredentialStore { return nil })
	}
	for life := range 2 {
		started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			if err := register(daemon); err != nil {
				t.Fatalf("life %d: %v", life, err)
			}
		})
		networkIds := []sidecar.Id{sidecar.NewId(), sidecar.NewId()}
		for _, networkId := range networkIds {
			if err := started.daemon.AddSidecar(networkId, &sidecar.Sidecar{}); err != nil {
				t.Fatalf("life %d, one more network: %v", life, err)
			}
		}
		for _, networkId := range networkIds {
			started.daemon.RemoveSidecar(networkId)
		}
		if err := register(started.daemon); !errors.Is(err, sidecar.ErrDaemonRegistration) {
			t.Fatalf("one daemon took its methods twice: %v", err)
		}
		started.daemon.Close()
		<-started.done
	}
}
