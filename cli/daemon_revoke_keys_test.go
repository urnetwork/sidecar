// The keys after a removal, in ur daemon as it starts (identity_revoke_group.go; DESIGN.md's KF4 and §7.10's commit and
// confirm rows): the device that removes another makes the next generation of each repo the removed one read, with no
// write asked for and no hint from gkm, and hands the removal's position to the network's HeadCheck state.

package cli

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A HeadCheck state that keeps the positions it is given and stops nothing.
type testUrRevokerStatus struct {
	stateLock sync.Mutex
	positions []uint64
}

func (self *testUrRevokerStatus) WitnessedAt() time.Time               { return time.Time{} }
func (self *testUrRevokerStatus) Unverified() [][]byte                 { return nil }
func (self *testUrRevokerStatus) SealAllowed(groupId sidecar.Id) error { return nil }
func (self *testUrRevokerStatus) ReportFork(fork sidecar.HeadFork)     {}
func (self *testUrRevokerStatus) TrackRevocation(position uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// as HeadStopState: a position that is tracked already changes nothing
	if !slices.Contains(self.positions, position) {
		self.positions = append(self.positions, position)
	}
}

func (self *testUrRevokerStatus) tracked() []uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.positions)
}

// The owner's second device makes a repo that both devices read, writes a file and removes the first device as lost. No
// effects are installed here: the daemon's own clients do it. Once the removal is answered, the repo's newest generation
// is the next one, made for the removal, while nobody wrote and the clock stood still.
func TestUrDaemonsRemovalOfADeviceChangesTheKeysAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	first, _, result := bootstrapTestDaemonOwner(t, ctx, net, engines)
	if startUrConfigFollower(first, sidecar.NewNoopLogger()) == nil {
		t.Fatal("no follower started on the first device")
	}
	if _, err := first.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	second, client := testUrJoinSecondOwnerDevice(t, ctx, net, engines, first, result)
	group := testUrClientsOf(second).builtGroup()
	repoId, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: second, Gkm: group, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(second)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("read by both devices")
	// a write that a loaded machine's store refused for now is tried again after a wait
	stop := passTestTime(ctx, net)
	if _, err := evs.Repo(repoId).Write(ctx, &sidecar.EvsWriteArgs{Path: "note", Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	stop()
	if !slices.Contains(client.State().RepoReaders(repoId), first.Identity().SidecarId) {
		t.Fatal("the first device does not read the repo")
	}
	before, err := group.CurrentRepoKey(ctx, repoId)
	if err != nil {
		t.Fatal(err)
	}

	status := &testUrRevokerStatus{}
	t.Cleanup(second.InstallHeadCheckStatus(status))
	// the gates load each statement a device posts before its post answers, as in the bridge block's test
	api := engines.Api()
	networkId := first.Identity().NetworkId
	api.RouteConfigDelta(networkId, func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error) {
		pin, err := api.AppendStatement(ctx, networkId, signedBytes)
		if err != nil {
			return nil, err
		}
		if err := engines.Sync(ctx, networkId); err != nil {
			return nil, err
		}
		return pin, nil
	})
	t.Cleanup(func() { api.RouteConfigDelta(networkId, nil) })
	revokeCtx, revokeCancel := context.WithTimeout(ctx, urTestTimeout)
	defer revokeCancel()
	plan, err := second.PreviewDeviceRevoke(revokeCtx, first.Identity().SidecarId, sidecar.DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	entry, _, err := second.RevokeDevice(revokeCtx, plan.PlanId, nil, nil)
	if err != nil || entry == nil {
		t.Fatalf("the removal: %v %v", entry, err)
	}

	after, err := group.CurrentRepoKey(ctx, repoId)
	if err != nil {
		t.Fatal(err)
	}
	if after.Generation() != before.Generation()+1 || after.Cause() != sidecar.GkmCauseRemove {
		t.Fatalf("the repo's key after the removal: generation %d for cause %d, was %d", after.Generation(), after.Cause(), before.Generation())
	}
	if positions := status.tracked(); !slices.Equal(positions, []uint64{entry.GetVersion()}) {
		t.Fatalf("the removals to be witnessed: %v, want the one at %d", positions, entry.GetVersion())
	}
}
