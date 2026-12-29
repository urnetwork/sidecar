//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Hands the package's own tests the ssh client that they drive git's ssh front with (evs_local_ssh_client_export_test.go).

package sidecar_test

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/sshclient"
)

func init() {
	sidecar.EvsTestSshClientPath = sshclient.Path
}
