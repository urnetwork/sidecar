//go:build !sidecar_http && !js

// HeadCheck's schedule (PROTO-M2-03): the first RPC with a peer each HeadCheckInterval starts one
// exchange; rounds pick at most two of other members and the rest own, sharing a repo first, on a
// seeded draw; rounds run at start and each interval; and the revoker's request runs one at once.

package sidecar

import (
	"context"
	mathrand "math/rand/v2"
	"slices"
	"testing"
)

// The first RPC with a peer each HeadCheckInterval starts one HeadCheck beside it: two calls start one,
// and a call an interval later starts another.
func TestHeadCheckFirstExchangePerIntervalTriggersOnce(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	if _, err := b.subprotocol.Handle(testCallType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		return []byte("answered"), nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	transport := a.subprotocol.headCheck.Load()
	before, _ := transport.exchangeCount.Get()
	for range 2 {
		if _, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, []byte("ask"), nil); err != nil {
			t.Fatal(err)
		}
	}
	a.awaitExchanges(before + 1)
	if count := len(a.sentHeadChecks(t)); count != 1 {
		t.Errorf("%d HeadChecks for two calls", count)
	}
	// the round at start, so the interval runs from it
	a.awaitRounds(1)
	a.clock.Advance(a.settings.HeadCheckInterval)
	b.clock.Advance(b.settings.HeadCheckInterval)
	a.awaitRounds(2)
	before, _ = transport.exchangeCount.Get()
	if _, err := a.subprotocol.Call(t.Context(), Id(b.clientId), testCallType, []byte("ask"), nil); err != nil {
		t.Fatal(err)
	}
	a.awaitExchanges(before + 1)
	if count := len(a.sentHeadChecks(t)); count != 2 {
		t.Errorf("%d HeadChecks after an interval", count)
	}
}

// Rounds pick at most HeadCheckRoundOtherMemberCount (a setting) of other members and fill the rest with own
// devices, those sharing a repo first; fewer candidates make fewer picks; a seed repeats its picks; and
// a peer not standing or suspended is never picked.
func TestHeadCheckRoundPicks(t *testing.T) {
	peers := map[Id]HeadCheckPeer{}
	candidates := []HeadCheckCandidate{}
	addCandidate := func(own bool, sharesRepo bool, peer HeadCheckPeer) Id {
		sidecarId := NewId()
		peers[sidecarId] = peer
		candidates = append(candidates, HeadCheckCandidate{SidecarId: sidecarId, Own: own, SharesRepo: sharesRepo})
		return sidecarId
	}
	standing := HeadCheckPeer{Admitted: true}
	otherSharing := []Id{addCandidate(false, true, standing), addCandidate(false, true, standing)}
	addCandidate(false, false, standing)
	addCandidate(false, true, HeadCheckPeer{Admitted: true, Suspended: true})
	ownSharing := addCandidate(true, true, standing)
	addCandidate(true, false, standing)
	addCandidate(true, false, standing)
	revoked := addCandidate(true, true, HeadCheckPeer{Admitted: true, Revoked: true})
	parked := addCandidate(true, true, HeadCheckPeer{Admitted: true, Parked: true})
	selfId := addCandidate(true, true, standing)
	peerState := testHeadCheckPeerMap(peers)

	random := testSeededRandom(1)
	picks := headCheckRoundPicks(candidates, peerState, selfId, 4, DefaultSidecarProtocolSettings().HeadCheckRoundOtherMemberCount, random)
	if len(picks) != 4 {
		t.Fatalf("%d picks", len(picks))
	}
	// the two others are the two sharing a repo, then own ones, the sharing one first
	if !slices.Contains(otherSharing, picks[0]) || !slices.Contains(otherSharing, picks[1]) || picks[2] != ownSharing {
		t.Errorf("picks %v", picks)
	}
	for _, pick := range picks {
		if pick == revoked || pick == parked || pick == selfId || peers[pick].Suspended {
			t.Errorf("picked %s", pick)
		}
	}
	if repeat := headCheckRoundPicks(candidates, peerState, selfId, 4, DefaultSidecarProtocolSettings().HeadCheckRoundOtherMemberCount, testSeededRandom(1)); !slices.Equal(repeat, picks) {
		t.Errorf("a seed repeated %v as %v", picks, repeat)
	}
	// fewer candidates than picks
	few := []HeadCheckCandidate{candidates[0], candidates[4]}
	if picks := headCheckRoundPicks(few, peerState, selfId, 4, DefaultSidecarProtocolSettings().HeadCheckRoundOtherMemberCount, random); len(picks) != 2 {
		t.Errorf("%d picks of two candidates", len(picks))
	}
	// others alone: at most two
	others := candidates[:3]
	if picks := headCheckRoundPicks(others, peerState, selfId, 4, DefaultSidecarProtocolSettings().HeadCheckRoundOtherMemberCount, random); len(picks) != DefaultSidecarProtocolSettings().HeadCheckRoundOtherMemberCount {
		t.Errorf("%d picks of other members only", len(picks))
	}
}

// A round runs at each start and each HeadCheckInterval with its picks, resolving a pick with no
// standing Hello through api's binding, checked against its admission.
func TestHeadCheckRoundsRunAtStartAndEachInterval(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	a.stateLock.Lock()
	a.candidates = []HeadCheckCandidate{{SidecarId: b.sidecarId, Own: true, SharesRepo: true}}
	a.stateLock.Unlock()
	// the round at start may have run before the candidates were set
	a.awaitRounds(1)
	sentCount := len(a.sentHeadChecks(t))
	a.clock.Advance(a.settings.HeadCheckInterval)
	a.awaitRounds(2)
	if count := len(a.sentHeadChecks(t)); count != sentCount+1 {
		t.Errorf("%d HeadChecks after a round with a pick, %d before", count, sentCount)
	}
	if a.stop.WitnessedAt() != a.clock.Now() {
		t.Errorf("the round did not witness: %s", a.stop.WitnessedAt())
	}
}

// A device starts before its state has loaded: its first round finds no one to pick, and the round it still owes runs as
// soon as the state names a peer, with no clock moved, and once. A start whose state names a peer already owes none, and
// neither does one whose requested round found the peer first.
func TestHeadCheckStartRoundWaitsForTheFirstPeer(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	world.hearsState = true
	phone := world.add(testMainChain, 10, nil)
	laptop := world.add(testMainChain, 10, nil)
	laptop.awaitRounds(1)
	started := laptop.clock.Now()
	awaitTestPage(t, "the start to wait for someone to pick", laptop.awaitCount, func(count int) bool { return count == 1 })
	if count := len(laptop.sentHeadChecks(t)); count != 0 {
		t.Fatalf("a start that knows no one sent %d HeadChecks", count)
	}
	// a state that names no peer yet, as one that holds this device alone
	laptop.knows(HeadCheckCandidate{SidecarId: laptop.sidecarId, Own: true, SharesRepo: true})
	own := HeadCheckCandidate{SidecarId: phone.sidecarId, Own: true, SharesRepo: true}
	laptop.knows(own)
	laptop.awaitRounds(2)
	if count := len(laptop.sentHeadChecks(t)); count != 1 || laptop.stop.WitnessedAt() != started {
		t.Fatalf("the start sent %d HeadChecks, and witnessed at %s", count, laptop.stop.WitnessedAt())
	}
	// what the state names later is the next round's
	laptop.knows(own)
	laptop.clock.Advance(laptop.settings.HeadCheckInterval)
	laptop.awaitRounds(3)
	if count := len(laptop.sentHeadChecks(t)); count != 2 || laptop.awaitCount.Value() != 1 {
		t.Fatalf("the start and one interval sent %d HeadChecks, and waited %d times", count, laptop.awaitCount.Value())
	}

	world.known = []HeadCheckCandidate{own}
	tablet := world.add(testMainChain, 10, nil)
	tablet.awaitRounds(1)
	if count := len(tablet.sentHeadChecks(t)); count != 1 || tablet.awaitCount.Value() != 0 {
		t.Fatalf("a start that knows the phone sent %d HeadChecks, and waited %d times", count, tablet.awaitCount.Value())
	}

	// asked for a round between its state's load and the word of it
	world.known = nil
	desktop := world.add(testMainChain, 10, nil)
	desktop.awaitRounds(1)
	awaitTestPage(t, "the desktop's start to wait", desktop.awaitCount, func(count int) bool { return count == 1 })
	desktop.stateLock.Lock()
	desktop.candidates = []HeadCheckCandidate{own}
	desktop.stateLock.Unlock()
	desktop.clock.Advance(desktop.settings.HeadCheckInterval)
	desktop.awaitRounds(2)
	desktop.knows(own)
	desktop.clock.Advance(desktop.settings.HeadCheckInterval)
	desktop.awaitRounds(3)
	if count := len(desktop.sentHeadChecks(t)); count != 2 {
		t.Fatalf("two intervals after a start that knew no one sent %d HeadChecks", count)
	}
}

// A start that a peer refused, as one that has not read this device's admission yet does, runs its round again
// HeadCheckTimeout later, until it has a witness and a bounded number of times; from then on the interval's rounds run.
func TestHeadCheckStartRoundRunsAgainUntilAWitness(t *testing.T) {
	for _, check := range []struct {
		name string
		// how many of the start's rounds the phone refuses
		refusedCount int
		wantRounds   int
	}{
		{name: "refused once", refusedCount: 1, wantRounds: 2},
		{name: "refused each time", refusedCount: headCheckStartRoundCount, wantRounds: headCheckStartRoundCount},
	} {
		t.Run(check.name, func(t *testing.T) {
			world := newTestHeadCheckWorldOf(t, 10)
			world.hearsState = true
			phone := world.add(testMainChain, 10, nil)
			laptop := world.add(testMainChain, 10, nil)
			laptop.awaitRounds(1)
			awaitTestPage(t, "the start to wait for someone to pick", laptop.awaitCount, func(count int) bool { return count == 1 })
			phone.source.setPeer(laptop.sidecarId, HeadCheckPeer{Admitted: true, Parked: true})
			laptop.knows(HeadCheckCandidate{SidecarId: phone.sidecarId, Own: true, SharesRepo: true})
			for round := 1; round <= check.wantRounds; round += 1 {
				laptop.awaitRounds(uint64(1 + round))
				if refused := round <= check.refusedCount; laptop.stop.WitnessedAt().IsZero() != refused {
					t.Fatalf("round %d of the start: witnessed at %s", round, laptop.stop.WitnessedAt())
				}
				if round == check.refusedCount {
					phone.source.setPeer(laptop.sidecarId, HeadCheckPeer{Admitted: true})
				}
				if round < check.wantRounds {
					laptop.clock.Advance(laptop.settings.HeadCheckTimeout)
				}
			}
			// no further round of the start runs before the interval's
			laptop.clock.Advance(laptop.settings.HeadCheckTimeout)
			laptop.clock.Advance(laptop.settings.HeadCheckInterval - laptop.settings.HeadCheckTimeout)
			laptop.awaitRounds(uint64(2 + check.wantRounds))
			if count := len(laptop.sentHeadChecks(t)); count != check.wantRounds+1 || laptop.stop.WitnessedAt() != laptop.clock.Now() {
				t.Fatalf("%d HeadChecks for %d rounds of the start and one interval, witnessed at %s", count, check.wantRounds, laptop.stop.WitnessedAt())
			}
		})
	}
}

// A revocation this device signed asks for a round at once, and the round's peer, holding a pin past it,
// clears it.
func TestHeadCheckRevokerRoundClearsTheRevocation(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	a.stateLock.Lock()
	a.candidates = []HeadCheckCandidate{{SidecarId: b.sidecarId, Own: true, SharesRepo: true}}
	a.stateLock.Unlock()
	a.awaitRounds(1)
	rounds, _ := a.subprotocol.headCheck.Load().roundCount.Get()
	a.clock.Advance(a.settings.HeadCheckTimeout)
	a.stop.TrackRevocation(9)
	a.awaitRounds(rounds + 1)
	if positions := a.stop.UnwitnessedRevocations(); len(positions) != 0 {
		t.Errorf("unwitnessed %v", positions)
	}
}

// A peer state from a map.
type testHeadCheckPeerMap map[Id]HeadCheckPeer

func (self testHeadCheckPeerMap) HeadCheckPeer(sidecarId Id) HeadCheckPeer {
	return self[sidecarId]
}

// A draw in [0, n) from a seeded generator.
func testSeededRandom(seed uint64) func(n int) int {
	generator := mathrand.New(mathrand.NewPCG(seed, seed+1))
	return func(n int) int {
		return generator.IntN(n)
	}
}
