// FS-140 on T2 (owner decision 816; D-PROTO-23, D-PROTO-26): the row's registered case, a holder that lies, under
// every rule §22.8 gives it, and each clause's schedule (fs140.go) fixed on a Net of its own, FI-10 checked after
// every step; and FI-10's reading between two current stores, which compares their generations and ref heads alone.

package fault

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One clause's schedule on a Net of its own, failing t with the trace if it fails.
func fs140Run(t *testing.T, builder Builder) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	if result := Run(t.Context(), builder(net), net); result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// The registered case: H shows d and p two entries at n+1, its twin, the explorer's seeds and the committed traces.
func TestFs140(t *testing.T) {
	RunRow(t, "FS-140", "", nil)
}

func TestFs140LyingHolderForksDirectAndThroughAThirdDevice(t *testing.T) {
	fs140Run(t, Fs140LyingHolder)
}

func TestFs140HonestHoldersDevicesWitnessAtOnePin(t *testing.T) {
	fs140Run(t, Fs140HonestHolder)
}

func TestFs140WithholdingIsProvenThroughAThirdDevice(t *testing.T) {
	fs140Run(t, Fs140Withheld)
}

func TestFs140RelayedProofStopsTheDeviceBehindAtOnce(t *testing.T) {
	fs140Run(t, Fs140RelayedProof)
}

func TestFs140RelayedUnverifiedCountsNoOneAndStopsAtTheBound(t *testing.T) {
	fs140Run(t, Fs140RelayedUnverified)
}

func TestFs140LogBelowThePinIsRefusedAsARollback(t *testing.T) {
	fs140Run(t, Fs140Rollback)
}

func TestFs140LogBelowThePinMovesNoDeviceThatKeptItsLog(t *testing.T) {
	fs140Run(t, Fs140RollbackKeptLog)
}

func TestFs140IslandComparesNoOtherLog(t *testing.T) {
	fs140Run(t, Fs140Island)
}

// FI-10's reading across two current stores (D-PROTO-26): a store's device and an island's, whose logs differ from
// position 1, conflict at a generation's commitment or a ref's chain, as their HeadCheck compares them, and never at
// their auth pins or an epoch's authenticator, at each of which the same two devices read as of one store conflict.
func TestFi10ReadsOnlyGensAndRefsAcrossStores(t *testing.T) {
	networkId := sidecar.Id{0x4e}
	store := sidecartest.NewFakeHeadCheckApi(networkId)
	store.Append(10)
	island := store.Fork(0, "island")
	island.Append(10)
	device := func(sidecarId sidecar.Id, history *sidecartest.FakeHeadCheckApi) *sidecartest.HeadCheckSidecar {
		side := &sidecartest.HeadCheckSidecar{SidecarId: sidecarId, Device: sidecartest.NewFakeHeadCheckDevice(sidecarId, history)}
		if err := side.Device.Auth.ReachFromApi(10); err != nil {
			t.Fatal(err)
		}
		return side
	}
	for _, c := range []struct {
		name string
		set  func(side *sidecartest.HeadCheckSidecar, label string)
		// whether one at one position conflicts across two stores too
		across bool
	}{
		{name: "auth pin", set: func(*sidecartest.HeadCheckSidecar, string) {}},
		{name: "epoch", set: func(side *sidecartest.HeadCheckSidecar, label string) {
			side.Device.Heads.SetGroup(&protocol.GroupHead{GroupId: fs140GroupId.Bytes(), Epoch: 3, EpochAuthenticator: fs17Digest(label)})
		}},
		{name: "generation", across: true, set: func(side *sidecartest.HeadCheckSidecar, label string) {
			side.Device.Heads.SetGen(&protocol.GenHead{GroupId: fs140GroupId.Bytes(), Generation: 3, Commitment: fs17Digest(label)})
		}},
		{name: "ref", across: true, set: func(side *sidecartest.HeadCheckSidecar, label string) {
			side.Device.Heads.SetRef(&protocol.RefHead{RepoId: fs140RepoId.Bytes(), RefId: fs140RefId.Bytes(), Version: 7, Chain: fs17Digest(label)}, fs140GroupId)
		}},
	} {
		a := device(sidecar.Id{1}, store)
		x := device(sidecar.Id{2}, island)
		c.set(a, "one")
		c.set(x, "two")
		if conflict := fi10Conflict(a, x); conflict == "" {
			t.Errorf("%s: two logs read as one store conflict at nothing", c.name)
		}
		if conflict := fi10ConflictAcross(a, x, true); (conflict != "") != c.across {
			t.Errorf("%s: across two stores %q, want a conflict %t", c.name, conflict, c.across)
		}
		c.set(x, "one")
		if conflict := fi10ConflictAcross(a, x, true); conflict != "" {
			t.Errorf("%s: one head across two stores conflicts: %s", c.name, conflict)
		}
	}
}
