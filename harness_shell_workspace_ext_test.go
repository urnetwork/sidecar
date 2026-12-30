//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	_ "github.com/urnetwork/sidecar/scriptevs"
)

// SKL-19. A tool that writes a file and a script that changes it at the same time both end, the later one with its text.
func TestAWriteAndAScriptAtOnceBothEnd(t *testing.T) {
	sidecar.RunScriptBesideAWriteForTest(t)
}
