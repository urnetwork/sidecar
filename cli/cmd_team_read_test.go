//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package main

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur daemon serves each of the native SDK's Team reads once, as network methods that are never confirmed, so no
// confirming caller is needed for a read and no confirmed act can ride on one.
func TestUrDaemonServesTheTeamReads(t *testing.T) {
	for _, name := range []string{
		sidecar.DaemonMethodTeamReadScope, sidecar.DaemonMethodTeamReadRoles, sidecar.DaemonMethodTeamReadWait,
	} {
		served := []*sidecar.DaemonMethod{}
		for _, method := range urDaemonMethods("default", &testUrDaemonTarget{}, osKeyStoreKeyFile, nil) {
			if method.Name == name {
				served = append(served, method)
			}
		}
		if len(served) != 1 || served[0].Confirm || !served[0].Network || served[0].Handler == nil {
			t.Fatalf("ur daemon serves %d %s methods", len(served), name)
		}
	}
}
