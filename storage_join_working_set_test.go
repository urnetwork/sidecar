//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

func TestStorageJoinPageWorkingSet(t *testing.T) {
	join := sidecar.NewStorageJoinPageProbeForTest(t, heapprobe.Sample)
	heapprobe.Run(t, "store join projection pages", join, 4*1024*1024)
}

// Two legal signed bases can carry more than 4 MiB of decoded rows in one
// reply, even when the policy they encode is small. The prior page decoder
// held both raw rows in RAM during verification. Only the file-backed store
// and the joining verifier are exercised after the measurement starts.
func TestStorageJoinSignedRowsWorkingSet(t *testing.T) {
	join := sidecar.NewStorageJoinSignedRowsProbeForTest(t)
	heapprobe.Run(t, "store join signed base rows", join, 4*1024*1024)
}
