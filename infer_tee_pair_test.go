//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
	"time"
)

// Independent fake chips. The last entry is an additional endpoint on
// the same physical chip, with a different serving key.
func testTeeChips(count int) []*inferTeeVerifiedInvocation {
	instances := make([]*inferTeeVerifiedInvocation, 0, count+1)
	for i := range count {
		name := fmt.Sprintf("instance-%d", i)
		instance := &inferTeeVerifiedInvocation{instanceId: name, chip: sha256.Sum256([]byte(name)), publicKey: []byte(name), firstToken: time.Second}
		if i == 0 {
			instance.firstToken = time.Millisecond
		}
		if i < 4 {
			instance.holder = name
		}
		instances = append(instances, instance)
	}
	if count >= 4 {
		instances[2].holder = instances[1].holder
	}
	alias := *instances[0]
	alias.publicKey = []byte("another key")
	alias.instanceId = "alias"
	return append(instances, &alias)
}

// TEE-2. There are N chances to enter the circle. At most two include
// the fastest chip, even when the broker lists it under several keys.
func TestTeePairExposure(t *testing.T) {
	for _, n := range []int{3, 10} {
		choices := testTeeChips(n)
		seen := map[[sha256.Size]byte]int{}
		const runs = 2000
		for range runs {
			pair, err := inferDrawTeePair(choices, rand.Reader, func(v *inferTeeVerifiedInvocation) time.Duration { return v.firstToken })
			if err != nil || pair.second == nil || pair.first.chip == pair.second.chip || pair.first.holder != "" && pair.first.holder == pair.second.holder {
				t.Fatalf("invalid pair %+v: %v", pair, err)
			}
			if pair.first.firstToken > pair.second.firstToken {
				t.Fatal("slower endpoint selected")
			}
			seen[pair.first.chip]++
		}
		// More than six standard deviations even at ten chips.
		if speed := seen[choices[0].chip]; speed < runs*2/n-140 {
			t.Fatalf("fast chip sampled only %d times", speed)
		}
		for _, uses := range seen {
			if uses > runs*2/n+140 {
				t.Fatalf("a chip served %d of %d runs", uses, runs)
			}
		}
	}
}

// TEE-1. Only a freshly verified second is eligible for a hedge. An
// idle gap leaves the run in place, and a stale refusal cannot move it.
func TestTeePairPinsAndHedge(t *testing.T) {
	pins := newInferTeePins(DefaultInferTeeSettings())
	key := inferTeePinKey{runId: NewId(), provider: "ptest", providerModelId: "model"}
	timing := inferTeeTiming{provider: "ptest", model: "model"}
	now := time.Unix(1700000000, 0)
	choices := testTeeChips(10)
	first, err := pins.draw(key, true, timing, now, choices, rand.Reader)
	if err != nil || first.second == nil {
		t.Fatalf("draw %+v %v", first, err)
	}
	slices.Reverse(choices)
	for range 30 {
		now = now.Add(25 * time.Minute)
		pair, err := pins.draw(key, true, timing, now, choices, rand.Reader)
		if err != nil || pair.first.target() != first.first.target() || pair.second.target() != first.second.target() {
			t.Fatal("moved on idle")
		}
	}
	if got := pins.hedge(key, first.first.target(), choices); got == nil || got.target() != first.second.target() {
		t.Fatal("hedge missed its exact second")
	}
	limited := slices.DeleteFunc(slices.Clone(choices), func(inv *inferTeeVerifiedInvocation) bool { return inv.target() == first.second.target() })
	if got := pins.hedge(key, first.first.target(), limited); got != nil {
		t.Fatal("hedge used a third endpoint")
	}
	replaced := *first.second
	replaced.publicKey = []byte("changed key")
	if got := pins.hedge(key, first.first.target(), append(limited, &replaced)); got != nil {
		t.Fatal("hedge trusted a changed key")
	}
	pins.refused(key, first.first, first.second)
	pins.refused(key, first.first, nil)
	if id, _, ok := pins.kept(key); !ok || id != first.second.instanceId {
		t.Fatal("failed to promote exactly the second")
	}
	pins.refused(key, first.second, nil)
	if _, _, ok := pins.kept(key); ok {
		t.Fatal("two refusals left a stale pair")
	}
}

// The local first-token measurement for this exact model and band wins
// over a seller's estimate. A new serving key does not inherit it.
func TestTeePairLatency(t *testing.T) {
	pins := newInferTeePins(DefaultInferTeeSettings())
	choices := testTeeChips(2)[:2]
	now := time.Unix(1700000000, 0)
	timing := inferTeeTiming{provider: "ptest", model: "model"}
	pins.observed(timing, choices[0].target(), now.Add(-2*time.Second), now)
	pick := func(want *inferTeeVerifiedInvocation) {
		pair, err := pins.draw(inferTeePinKey{}, false, timing, now, choices, rand.Reader)
		if err != nil || pair.first != want {
			t.Fatalf("expected %s: %v", want.instanceId, err)
		}
	}
	pick(choices[1])
	timing.band++
	pick(choices[0])
	timing.band--
	choices[0].publicKey = []byte("replacement")
	pick(choices[0])
}
