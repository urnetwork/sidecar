// ur daemon's GCP adapter (owner decision 817; STORAGE-814 T66; DESIGN-COMPUTE.md §11.3): the root's GCP adapter over
// the hosted Sidecar's keychain, registered for the wizard from init. The daemon has no hardware key store, so each
// stack's key is a software key in its keychain (the root's cloud_key.go), and its Google sign-in listens on the
// desktop's loopback. Until a release names the OAuth client and the images (CloudGcpSettings), the sign-in and
// create answer CLOUD_NOT_OFFERED.

package main

import (
	"github.com/urnetwork/sidecar"
)

func init() {
	urCloudAdapters[sidecar.CloudGcp] = func(running *sidecar.Sidecar) (sidecar.CloudAdapter, error) {
		return running.NewCloudGcpAdapterOn(nil)
	}
}
