//go:build sidecar_testhooks

package fault

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs86CardsSignedStoreClock(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	schedule, _ := Fs86CardsSignedStoreClock(net)
	if result := Run(t.Context(), schedule, net); result.Err != nil {
		t.Fatalf("%s", result)
	}
}
