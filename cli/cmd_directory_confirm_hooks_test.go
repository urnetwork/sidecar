//go:build sidecar_testhooks

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A team directory whose evs answers nothing and keeps each call's context.
type testUrDirectoryAsks struct {
	sidecar.DirectoryCards
	asked chan context.Context
}

func (self *testUrDirectoryAsks) refuse(ctx context.Context) error {
	select {
	case self.asked <- ctx:
	default:
	}
	return errors.New("no evs in this test")
}

func (self *testUrDirectoryAsks) Refs(ctx context.Context, repoId sidecar.Id, movedAfter uint64) (*sidecar.DirectoryRefListing, error) {
	return nil, self.refuse(ctx)
}

func (self *testUrDirectoryAsks) ReadStreams(ctx context.Context, repoId sidecar.Id, reads []*sidecar.DirectoryStreamRead) ([]*sidecar.DirectoryStreamVersions, error) {
	return nil, self.refuse(ctx)
}

func (self *testUrDirectoryAsks) ReadCards(ctx context.Context, repoId sidecar.Id, afterVersion uint64) (*sidecar.DirectoryCardsChanges, error) {
	return nil, self.refuse(ctx)
}

// The daemon's own directory backends hand a decision to the network's directory with this host's presence check, which
// the decision's grant is signed under: the directory's first read of the decision, its sync, carries it.
func TestDaemonDirectoryDecisionCarriesTheHostsPresenceCheck(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	client, err := running.DirectoryClient()
	if err != nil {
		t.Fatal(err)
	}
	directoryId, memberId := network.Id("directory"), network.Owner().MemberId
	auth := sidecartest.NewFakeDirectoryAuth()
	auth.Append(&sidecartest.FakeDirectoryAuthFixture{
		Sidecars:    map[sidecar.Id]*sidecartest.FakeDirectorySidecar{running.Identity().SidecarId: {MemberId: &memberId, ConfigWriter: true}},
		Repos:       map[sidecar.Id]*sidecartest.FakeDirectoryRepo{directoryId: {Kind: protocol.RepoKind_REPO_KIND_DIRECTORY}},
		DirectoryId: &directoryId,
		TimeMillis:  network.Clock().Now().UnixMilli(),
	})
	asks := &testUrDirectoryAsks{asked: make(chan context.Context, 1)}
	client.Bind(asks, auth.Tip)
	client.SetSyncOnAskForTest(true)

	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil).daemon
	daemon.SetPresenceProvider(&testUrKeylessPresence{})
	backends := urDirectoryBackends(&urDaemonNetwork{daemon: daemon})
	if _, err := backends.Decide(world.ctx, running, &sidecar.DirectoryDecideArgs{RequestId: network.Id("request"), Approve: true}); err == nil {
		t.Fatal("a request nobody filed was decided")
	}
	select {
	case ctx := <-asks.asked:
		if sidecar.DirectoryDecideCheckForTest(ctx) == nil {
			t.Fatal("the daemon's decision takes no presence check")
		}
	default:
		t.Fatal("the decision never read the directory")
	}
}
