package main

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// The composed daemon serves an app's auth key names, the act that files one behind the person's confirmation, and a
// target with no daemon serves neither.
func TestUrAdminAuthKeyMethodsAreRegistered(t *testing.T) {
	target := &testUrDevicesTarget{}
	startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) { target.daemon = daemon })
	confirms := map[string]bool{}
	for _, extension := range urDaemonMethodExtensions {
		for _, method := range extension(target) {
			confirms[method.Name] = method.Confirm
		}
	}
	for name, confirm := range map[string]bool{sidecar.DaemonMethodAuthKeyNames: false, sidecar.DaemonMethodAuthKeyName: true} {
		if got, ok := confirms[name]; !ok || got != confirm {
			t.Errorf("%s: registered %t, confirm %t", name, ok, got)
		}
	}
	if methods := urAdminAuthKeyMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Errorf("a target with no daemon serves %d methods", len(methods))
	}
}
