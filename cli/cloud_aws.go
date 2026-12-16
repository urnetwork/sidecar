// ur daemon's AWS adapter (owner decision 817; STORAGE-814 T67; DESIGN-COMPUTE.md §11.3): the root's AWS adapter over
// the hosted Sidecar's keychain, registered for the wizard from init. The daemon has no hardware key store, so each
// stack's key is a software key in its keychain (the root's cloud_key.go).

package main

import (
	"github.com/urnetwork/sidecar"
)

func init() {
	urCloudAdapters[sidecar.CloudAws] = func(running *sidecar.Sidecar) (sidecar.CloudAdapter, error) {
		return running.NewCloudAwsAdapterOn(nil)
	}
}
