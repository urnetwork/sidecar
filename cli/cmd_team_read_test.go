//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package main

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur daemon serves the native SDK's Team read scope once, a network method that is never confirmed, so no confirming
// caller is needed for a read and no confirmed act can ride on it.
func TestUrDaemonServesTheTeamReadScope(t *testing.T) {
	served := []*sidecar.DaemonMethod{}
	for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
		if method.Name == sidecar.DaemonMethodTeamReadScope {
			served = append(served, method)
		}
	}
	if len(served) != 1 || served[0].Confirm || !served[0].Network || served[0].Handler == nil {
		t.Fatalf("ur daemon serves %d %s methods", len(served), sidecar.DaemonMethodTeamReadScope)
	}
}
