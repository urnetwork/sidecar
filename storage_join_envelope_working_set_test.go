//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// The projection allows existing protobuf extensions and permits each of
// these envelopes. A Genesis extension changes A_0, so the fixture signs its
// base on the extended Genesis. An AuthEntry extension leaves A_n unchanged.
func TestStorageJoinEnvelopeWorkingSet(t *testing.T) {
	for _, name := range []string{"Signed Genesis", "AuthEntry", "Genesis evidence"} {
		t.Run(name, func(t *testing.T) {
			join := sidecar.NewStorageJoinEnvelopeProbeForTest(t, name, heapprobe.Sample)
			heapprobe.Run(t, "store join wire envelope", join, 4*1024*1024)
		})
	}
}
