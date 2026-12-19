//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/rand"
	"testing"
	"time"
)

// Test each ordering at p95. A held destination cannot be substituted
// after rediscovery, even by the same serving name with another key.
func TestTeePairHedgeClaim(t *testing.T) {
	key := inferTeePinKey{runId: NewId(), provider: "seller", providerModelId: "pinned"}
	pins := newInferTeePins(DefaultInferTeeSettings())
	choices := testTeeChips(4)
	pair, err := pins.draw(key, true, inferTeeTiming{}, time.Unix(1700000000, 0), choices, rand.Reader)
	if err != nil || pair.second == nil {
		t.Fatal("missing pair", err)
	}
	first := &inferTeeRace{}
	if first.claim() != nil || !first.sending(key, pair, pair.first) {
		t.Fatal("claimed before send")
	}
	won := first.claim()
	if won == nil || first.claim() != nil || !first.ended() || first.sending(key, pair, pair.second) {
		t.Fatal("more than one claim on the other instance")
	}
	fresh := *pair.second
	if got := won.resolve(pins, key, []*inferTeeVerifiedInvocation{pair.first, &fresh}); got != &fresh {
		t.Fatal("replayed old admission instead of requiring the fresh one")
	}
	fresh.publicKey = []byte("other")
	wrong := key
	wrong.providerModelId = "changed"
	if won.resolve(pins, key, []*inferTeeVerifiedInvocation{pair.first, &fresh}) != nil || won.resolve(pins, wrong, choices) != nil {
		t.Fatal("changed key or model admitted")
	}
	moved := &inferTeeRace{}
	if !moved.sending(key, pair, pair.first) || moved.ended() || moved.claim() != nil || !moved.sending(key, pair, pair.second) || moved.claim() != nil {
		t.Fatal("a capacity move reused the other target")
	}
	pins.refused(key, pair.first, pair.second)
	if won.resolve(pins, key, choices) != nil {
		t.Fatal("stale pin")
	}
}
