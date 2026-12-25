//go:build linux && !android

// The Linux stores (§5.9): on a desktop, U's wrap in the Secret Service over the session D-Bus (keychain_dbus.go); on a
// headless host, the pass, else a 0600 key file with a warning in `ur status`. A host with no session bus, or no Secret
// Service that can keep an item, is headless. The store that wraps U is chosen once (keychain_choice.go): once it is the Secret Service, one that
// does not answer, or a locked collection, is Failed or Locked, never Absent (D-CORE-15).

package main

import (
	"fmt"
	"os"

	"github.com/urnetwork/sidecar"
)

// The Secret Service on a desktop; on a headless host the key file, when args allow it, else the pass alone.
func newOsKeyStore(args *osKeyStoreArgs) (sidecar.SidecarKeyStore, osKeyStoreKind, error) {
	choice := &osKeyStoreChoice{
		Directory:       args.Directory,
		KeyFileFallback: args.KeyFileFallback,
		Backend:         args.Backend,
		Connect: func() (secretServiceConnection, error) {
			// read at each connection, since a desktop's session may start after the daemon
			address := sessionBusAddress(os.Getenv, fmt.Sprintf("/run/user/%d", os.Getuid()))
			service, err := connectSecretService(address, args.OperationTimeout)
			if err != nil {
				return nil, err
			}
			return service, nil
		},
		Log: args.Log,
	}
	return choice.open()
}
