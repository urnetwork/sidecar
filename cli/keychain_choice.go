// A daemon's key store where the platform's own does not open (§5.9, D-CORE-15): while one wraps U already, nothing is
// read, created or deleted on a guess, and no device is taken for lost. Which of Linux's two stores wraps U is
// keychain_noted.go's.

package cli

import (
	"errors"

	"github.com/urnetwork/sidecar"
)

// The key store that wraps U cannot be told or does not open: nothing is read, created or deleted until it does.
const osKeyStoreUnavailable osKeyStoreKind = "unavailable"

// A key store that refuses every call, for one that is there and cannot be used: Failed, so nobody takes it for empty.
type failedKeyStore struct{}

func (self failedKeyStore) PutSecret(name string, value []byte) sidecar.SidecarKeyStoreStatus {
	return sidecar.SidecarKeyStoreFailed
}

func (self failedKeyStore) GetSecret(name string) ([]byte, sidecar.SidecarKeyStoreStatus) {
	return nil, sidecar.SidecarKeyStoreFailed
}

func (self failedKeyStore) DeleteSecret(name string) sidecar.SidecarKeyStoreStatus {
	return sidecar.SidecarKeyStoreFailed
}

// The key store of a daemon whose state is in backend, as open answers it: a platform store that does not open, where one
// wraps U already, is one that fails, since with none the wrap would read as lost.
func daemonKeyStore(backend sidecar.SidecarStoreBackend, log sidecar.Logger, open func() (sidecar.SidecarKeyStore, osKeyStoreKind, error)) (sidecar.SidecarKeyStore, osKeyStoreKind) {
	store, kind, err := open()
	if err == nil && store != nil {
		return store, kind
	}
	if err == nil {
		err = errors.New("this system has none")
	}
	if wrapped, wrapErr := sidecar.SidecarKeyStoreWrapsUnlockKey(backend); wrapErr != nil || wrapped {
		log.Errorf("[ur]the key store that holds the unlock key does not open, and nothing opens, is created or is deleted until it does: %s", err)
		return failedKeyStore{}, osKeyStoreUnavailable
	}
	log.Warningf("[ur]no OS key store: the pass alone wraps the unlock key: %s", err)
	return nil, osKeyStorePass
}
