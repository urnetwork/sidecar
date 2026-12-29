//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The bridge evs_local_ssh_client_test.go's external half sets the ssh client through: the package's own tests import nothing
// of sidecartest. Tests only.

package sidecar

import "testing"

// The path of the ssh that the tests of git's ssh front run (sidecartest/sshclient).
var EvsTestSshClientPath func(t testing.TB) string
