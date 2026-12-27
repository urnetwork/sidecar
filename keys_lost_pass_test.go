//go:build !ios_extension && !js

package sidecar

import (
	"slices"
	"testing"
)

// The networks that a pass opens again are named one by one, before and after the first came back, and none without a pass.
func TestThePassNamesTheNetworksItOpens(t *testing.T) {
	for _, pass := range [][]byte{testPass, nil} {
		world, backend, keyStore, _ := newLostKeyTestStore(t, pass)
		first, second := world.records[0].NetworkId, world.records[1].NetworkId
		instance := reopenLostKey(t, backend, keyStore, ErrSidecarKeystoreLost)
		require := func(when string, networkIds ...Id) {
			t.Helper()
			if pass == nil {
				networkIds = nil
			}
			if got := instance.PassOpensLostNetworks(); !slices.Equal(got, networkIds) {
				t.Errorf("%s, a pass: %t: %v, want %v", when, pass != nil, got, networkIds)
			}
		}
		require("the key is lost", first, second)
		if err := world.startOver(instance, 0); err != nil {
			t.Fatal(err)
		}
		require("the first started over", second)
		if pass == nil {
			continue
		}
		if err := instance.UnlockLostNetworks(pass); err != nil {
			t.Fatal(err)
		}
		require("the pass opened the second")
	}
}
