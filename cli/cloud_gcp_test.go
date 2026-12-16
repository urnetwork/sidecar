// ur daemon's GCP adapter: registered for the wizard beside AWS's.

package main

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestCloudGcpRegisteredForTheDaemon(t *testing.T) {
	if urCloudAdapters[sidecar.CloudGcp] == nil {
		t.Fatal("the daemon registers no GCP adapter")
	}
}
