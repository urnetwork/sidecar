// FS-17 on T2 (PROTO-M2-05): the row's registered case under every rule §22.8 gives it, and each
// clause's schedule (fs17.go) fixed, FI-10 checked after every step.

package fault

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One clause's schedule on a Net of its own, failing t with the trace if it fails.
func fs17Run(t *testing.T, builder Builder) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	if result := Run(t.Context(), builder(net), net); result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// Neither a fetch's relative timeout nor a scheduled callback at the same
// instant proves that the proof request has armed its wait. A canceled context
// makes the absence check immediate without advancing the fake clock.
func TestFs17TimeoutWaitsForTheProofRequestDeadline(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	start := net.Clock().Now()
	at := start.Add(fs17Settings.HeadCheckTimeout)
	net.Clock().After(fs17Settings.HeadCheckTimeout)
	net.Clock().AfterFuncAt(at, func() {})
	timeout := fs17CallTimesOut("d")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := timeout.Action(ctx, net); !errors.Is(err, context.Canceled) || !net.Clock().Now().Equal(start) {
		t.Fatalf("moved without a request: clock %s, error %v", net.Clock().Now(), err)
	}
	deadline := net.Clock().AfterAt(at)
	if err := timeout.Action(t.Context(), net); err != nil {
		t.Fatal(err)
	}
	select {
	case fired := <-deadline:
		if !fired.Equal(at) || !net.Clock().Now().Equal(at) {
			t.Fatalf("deadline %s, clock %s, want %s", fired, net.Clock().Now(), at)
		}
	default:
		t.Fatal("request deadline did not fire")
	}
}

// The registered case: one ref forked under an unchanged epoch, its twin, the explorer's seeds and the
// committed traces.
func TestFs17(t *testing.T) {
	RunRow(t, "FS-17", "", nil)
}

func TestFs17ManyRefsShowWithinCeilExchanges(t *testing.T) {
	fs17Run(t, Fs17ManyRefs)
}

func TestFs17GenerationForkTwoAgentsSee(t *testing.T) {
	fs17Run(t, Fs17GenFork)
}

func TestFs17WithheldProofStopsAtOnce(t *testing.T) {
	fs17Run(t, Fs17WithheldProof)
}

func TestFs17ProofDroppedIsUnverifiedAndStopsAtTheBound(t *testing.T) {
	fs17Run(t, Fs17ProofDropped)
}

func TestFs17RelayedProofStopsTheWriter(t *testing.T) {
	fs17Run(t, Fs17RelayedProof)
}

func TestFs17ChainOfRelaysStopsTheWriterTwoHopsOn(t *testing.T) {
	fs17Run(t, Fs17ChainOfRelays)
}

func TestFs17RelayedProofDroppedStopsAtTheBound(t *testing.T) {
	fs17Run(t, Fs17RelayedProofDropped)
}

func TestFs17PhoneHolderServesFromItsNewestEntries(t *testing.T) {
	fs17Run(t, Fs17PhoneHolder)
}

func TestFs17PhoneNotFoundRelaysUnverifiedUntilRevoked(t *testing.T) {
	fs17Run(t, Fs17PhoneNotFound)
}

func TestFs17PeersWithoutStandingNeverCount(t *testing.T) {
	fs17Run(t, Fs17StandingPeers)
}

func TestFs17CatchUpRefreshesAndStaleDoesNot(t *testing.T) {
	fs17Run(t, Fs17CatchUp)
}

// fs17FetchTimesOut moves the clock to a fetch's deadline only once the halfway try has started, whatever
// else waits on the halfway and the deadline: here a loop that runs every 5 minutes from the clock's
// start, as each sidecar's seal keeper does, setting its next wait as its last fires. A move on that
// loop's timer alone ran the try at the deadline, so the claimant's proof request waited past every move
// the schedule made (TestFs17ProofDroppedIsUnverifiedAndStopsAtTheBound's and
// TestFs17RelayedProofDroppedStopsAtTheBound's stall).
func TestFs17FetchTimesOutWaitsForTheHalfwayTry(t *testing.T) {
	half := fs17Settings.HeadCheckFetchTimeout / 2
	for _, tried := range []bool{false, true} {
		func() {
			net := sidecartest.NewNet(t.Context(), nil)
			defer net.Close()
			clock := net.Clock()
			start := clock.Now()
			// the 5-minute loop, its next wait set as its first fires at the halfway: one at the deadline
			clock.AfterFunc(half, func() {
				clock.After(half)
			})
			// HeadCheck's halfway wait, which starts the try, and with it the try's fetch timeout
			clock.AfterFunc(half, func() {
				if tried {
					clock.After(fs17Settings.HeadCheckTimeout)
				}
			})
			// a wait for a timer the clock does not hold then ends at once
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			err := fs17FetchTimesOut("w").Action(ctx, net)
			switch {
			case tried && (err != nil || !clock.Now().Equal(start.Add(fs17Settings.HeadCheckFetchTimeout))):
				t.Errorf("the try started: %v, the clock %s on, want the deadline", err, clock.Now().Sub(start))
			case !tried && (err == nil || !clock.Now().Equal(start.Add(half))):
				t.Errorf("no try: %v, the clock %s on, want it held at the halfway", err, clock.Now().Sub(start))
			}
		}()
	}
}

// FI-10's conflict reading bites: two devices whose pins differ at one position, an auth digest, a
// generation's commitment, an epoch's authenticator or a ref's chain, conflict, each beside its twin at one
// pin, and a device merely behind conflicts with no one.
func TestFi10ReadsEachConflict(t *testing.T) {
	networkId := sidecar.Id{0x4e}
	api := sidecartest.NewFakeHeadCheckApi(networkId)
	api.Append(10)
	device := func(sidecarId sidecar.Id, history *sidecartest.FakeHeadCheckApi, version uint64) *sidecartest.HeadCheckSidecar {
		side := &sidecartest.HeadCheckSidecar{SidecarId: sidecarId, Device: sidecartest.NewFakeHeadCheckDevice(sidecarId, history)}
		if err := side.Device.Auth.ReachFromApi(version); err != nil {
			t.Fatal(err)
		}
		return side
	}
	ahead := device(sidecar.Id{1}, api, 10)
	behind := device(sidecar.Id{2}, api, 6)
	if conflict := fi10Conflict(ahead, behind); conflict != "" {
		t.Errorf("a device behind conflicts: %s", conflict)
	}
	fork := api.Fork(8, "other")
	fork.Append(3)
	forked := device(sidecar.Id{3}, fork, 11)
	if conflict := fi10Conflict(ahead, forked); conflict == "" {
		t.Error("an auth fork read as none")
	}
	for _, c := range []struct {
		name string
		set  func(side *sidecartest.HeadCheckSidecar, label string)
	}{
		{name: "generation", set: func(side *sidecartest.HeadCheckSidecar, label string) {
			side.Device.Heads.SetGen(&protocol.GenHead{GroupId: fs17GroupId.Bytes(), Generation: 3, Commitment: fs17Digest(label)})
		}},
		{name: "epoch", set: func(side *sidecartest.HeadCheckSidecar, label string) {
			side.Device.Heads.SetGroup(&protocol.GroupHead{GroupId: fs17GroupId.Bytes(), Epoch: 3, EpochAuthenticator: fs17Digest(label)})
		}},
		{name: "ref", set: func(side *sidecartest.HeadCheckSidecar, label string) {
			side.Device.Heads.SetRef(&protocol.RefHead{RepoId: fs17RepoId.Bytes(), RefId: fs17RefId.Bytes(), Version: 7, Chain: fs17Digest(label)}, fs17GroupId)
		}},
	} {
		a := device(sidecar.Id{4}, api, 10)
		b := device(sidecar.Id{5}, api, 10)
		c.set(a, "one")
		c.set(b, "one")
		if conflict := fi10Conflict(a, b); conflict != "" {
			t.Errorf("%s: one pin conflicts: %s", c.name, conflict)
		}
		c.set(b, "two")
		if conflict := fi10Conflict(a, b); conflict == "" {
			t.Errorf("%s: a fork read as none", c.name)
		}
	}
}
