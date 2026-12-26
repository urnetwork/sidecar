//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Saves what planned answers on a device that asks its person's key, as a browser does, and which says yes once
// whileAsked is done. Answers what it was asked for too.
func TlsBlockSaveAskedForTest(t *testing.T, planned func() (*ConfigWriter, *TlsBlockSavePlan, *ConfigHeadTip, error), whileAsked func()) (*bridge.AuthPin, []HarnessSave, error) {
	t.Helper()
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	saver.open = func(context.Context) { whileAsked() }
	pin, err := world.core.tlsBlockSaveAsked(t.Context(), planned)
	return pin, saver.asked, err
}
