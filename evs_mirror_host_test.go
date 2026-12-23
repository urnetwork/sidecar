//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// What a mirror host tells ur status of the other devices (evs_mirror_host.go; §11.13's status row): the newest time each
// one signed, not when this device read it. The host's rounds run in sidecartest/evs_mirror_host_world_test.go.

package sidecar

import (
	"testing"
	"time"
)

func TestEvsMirrorHostKeepsTheNewestTimeADeviceSigned(t *testing.T) {
	clock := newTestConfigClock()
	host, err := NewEvsMirrorHost(t.Context(), &EvsMirrorHostArgs{
		Client: func() (*EvsClient, error) { return nil, nil }, Plan: func() *EvsMirrorHostPlan { return nil }, Clock: clock, Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	indexerId, refId := evsTestId("indexer"), evsTestId("ref")
	hosted := &evsHostedMirror{refIdVersions: map[Id]uint64{}, refIdHeads: map[Id]uint64{}}
	if _, seen := host.SeenAt(indexerId); seen {
		t.Fatal("a device nothing was read of was seen")
	}
	now := clock.Now()
	for i, signed := range []struct {
		what string
		at   time.Time
		want time.Time
	}{
		{"a push weeks old, read as this device starts", now.Add(-21 * 24 * time.Hour), now.Add(-21 * 24 * time.Hour)},
		{"a newer one", now.Add(-time.Hour), now.Add(-time.Hour)},
		{"an older one of another ref, read after it", now.Add(-48 * time.Hour), now.Add(-time.Hour)},
		{"one by a clock ahead of this device's", now.Add(time.Hour), now},
	} {
		host.changed(hosted, &EvsRepoChange{RefId: refId, Version: uint64(i + 1), SignerSidecarId: indexerId, SignedAt: signed.at})
		if at, seen := host.SeenAt(indexerId); !seen || !at.Equal(signed.want) {
			t.Fatalf("after %s the newest sign is %s, want %s", signed.what, at, signed.want)
		}
	}
}
