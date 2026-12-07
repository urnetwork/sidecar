//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A device's hints stream to its holder on the Net (§9.9's kind 2, §6.8's Local stores, §22.5's "hints after a
// reconnect"; FS-129's S14 clause, I's hint reaching P on its open hints stream): sidecartest.StorageSocketWorld's real
// Sidecars, the real sockets engine and the M2 storage service on the holder, whose router is the service's
// ServiceHost.Push. A device keeps its one hints stream through its StorageHolderLink (KeepHints), read into its
// generation's push feed through a holder lane (Subprotocol.HolderLane), where its subscribers hear it:
//
//   - a lease's commit, through evs's own EvsHintNotifier over the held store's memory, reaches the device's
//     subscriber at the 100 ms batch's end, under 2 s of the Net's fake clock;
//   - the holder away and back: a stream dialed while it is away leaves the link offline and the dialer waiting on
//     it, and the reconnect's reset carries what moved meanwhile, a repo's commit and the log's next position under
//     team (LogLanded, the sequencer's Landed hook, called here as the storage service's wiring will);
//   - overflow: StreamQueueMaxCount hints the stream has not taken end it, and the next stream's reset carries the
//     newest version;
//   - team never lowered: an older log position gives the device nothing.
//
// Every wait is a channel or the fake clock, bounded in real time only as a failure's bound; nothing sleeps.

package sidecar_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A component handing over each generation's env as it attaches.
type storageHintNetComponent struct {
	envs chan *sidecar.SidecarEnv
}

func (self *storageHintNetComponent) Name() string {
	return "storage-hints-net"
}

func (self *storageHintNetComponent) Attach(env *sidecar.SidecarEnv) error {
	select {
	case self.envs <- env:
	default:
	}
	return nil
}

func (self *storageHintNetComponent) Close() {
}

// A device's hints from its holder: its generation's env and holder lane, the notices of the holder's topics its
// subscribers hear, its link, and the link's dialer.
type storageHintNetDevice struct {
	env     *sidecar.SidecarEnv
	lane    *sidecar.PushHolderLane
	notices chan sidecar.PushNotice
	link    *sidecar.StorageHolderLink
	dialer  *sidecar.StorageHintDialer
}

// device's lane, subscribed to evs: and team, and its link to the holder; its hints stream kept when keep.
func storageHintNetDeviceOf(t *testing.T, ctx context.Context, world *sidecartest.StorageSocketWorld, device *sidecartest.StorageSocketDevice, keep bool) *storageHintNetDevice {
	t.Helper()
	component := &storageHintNetComponent{envs: make(chan *sidecar.SidecarEnv, 1)}
	remove, err := device.Sidecar().AddComponent(component)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	kept := &storageHintNetDevice{notices: make(chan sidecar.PushNotice, 64)}
	select {
	case kept.env = <-component.envs:
	case <-ctx.Done():
		t.Fatalf("%s's component never attached", device.Name)
	}
	kept.lane, err = kept.env.Subprotocol.HolderLane(world.Holder.Identity.SidecarId)
	if err != nil {
		t.Fatal(err)
	}
	for _, topic := range []string{sidecar.PushTopicEvsPrefix, sidecar.PushTopicTeam} {
		remove, err := kept.env.Subprotocol.Subscribe(topic, func(notice sidecar.PushNotice) {
			// a callback must not block: a notice past the buffer is dropped, and the wait for it fails
			select {
			case kept.notices <- notice:
			default:
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(remove)
	}
	kept.link, err = world.Link(device)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kept.link.Close)
	if keep {
		kept.keep(t, ctx)
	}
	return kept
}

// The link's one hints stream, read into the lane until ctx ends.
func (self *storageHintNetDevice) keep(t *testing.T, ctx context.Context) {
	t.Helper()
	dialer, err := self.link.KeepHints(ctx, self.lane, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.dialer = dialer
}

// The device's client, as the holder's streams name it.
func (self *storageHintNetDevice) clientIds() []connect.Id {
	return []connect.Id{connect.Id(self.env.Identity.ClientId)}
}

// Waits until the dialer's stats satisfy done, failing once ctx ends.
func (self *storageHintNetDevice) await(t *testing.T, ctx context.Context, what string, done func(stats sidecar.StorageHintDialerStats) bool) sidecar.StorageHintDialerStats {
	t.Helper()
	for {
		stats, changed := self.dialer.Stats()
		if done(stats) {
			return stats
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("no %s: %+v", what, stats)
		}
	}
}

// The next notice, failing once ctx ends.
func (self *storageHintNetDevice) notice(t *testing.T, ctx context.Context) sidecar.PushNotice {
	t.Helper()
	select {
	case notice := <-self.notices:
		return notice
	case <-ctx.Done():
		t.Fatal("no notice")
		return sidecar.PushNotice{}
	}
}

// evs's views of the network: a state whose every repo the readers read.
type storageHintNetViews struct {
	networkId sidecar.Id
	readers   []sidecar.Id
}

func (self *storageHintNetViews) View(networkId sidecar.Id) (sidecar.GkmAuthView, evsservice.EvsAuthAnswer) {
	if networkId != self.networkId {
		return nil, evsservice.EvsAuthDenied
	}
	return &storageHintNetReaders{readers: self.readers}, evsservice.EvsAuthAllowed
}

// The readers of every repo; step 8's match asks the state nothing else.
type storageHintNetReaders struct {
	sidecar.GkmAuthView
	readers []sidecar.Id
}

func (self *storageHintNetReaders) RepoReaders(repoId sidecar.Id) []sidecar.Id {
	return self.readers
}

// evs's step 8 on the holder: its notifier over the held store's memory and router, the device's sidecar the repos'
// reader, and the device's lease on the whole of repoId, as POST /evs/v1/subscriptions writes it for its client.
func storageHintNetNotifier(t *testing.T, ctx context.Context, world *sidecartest.StorageSocketWorld, clock sidecar.Clock, device *storageHintNetDevice, repoId sidecar.Id) *evsservice.EvsHintNotifier {
	t.Helper()
	holder := sidecar.EvsKeyId(device.env.Identity.ClientId) + "." + sidecar.EvsKeyId(device.env.Identity.SidecarId)
	now := clock.Now()
	reply, err := world.Service.Host().Redis.RunScript(ctx, evsservice.LeasePutScript, []string{evsservice.LeaseKey(repoId), evsservice.LeaseVersionKey(repoId)}, []string{
		strconv.FormatInt(now.UnixMilli(), 10), holder, "1000", strconv.FormatInt(time.Hour.Milliseconds(), 10),
		holder + "|*|1|", strconv.FormatInt(now.Add(time.Hour).UnixMilli(), 10),
	})
	if err != nil || reply.Integer != 1 {
		t.Fatalf("the lease: %+v, %v", reply, err)
	}
	views := &storageHintNetViews{networkId: world.NetworkId, readers: []sidecar.Id{device.env.Identity.SidecarId}}
	return evsservice.NewEvsHintNotifier(ctx, clock, world.Service.Host().Redis, world.Service.Push(), views, sidecar.NewNoopLogger())
}

// A commit of refId at version, as step 8 hands it to the notifier: the push sequence it raised.
func storageHintNetCommit(t *testing.T, ctx context.Context, notifier *evsservice.EvsHintNotifier, world *sidecartest.StorageSocketWorld, clock sidecar.Clock, repoId sidecar.Id, refId sidecar.Id, version uint64) uint64 {
	t.Helper()
	sequence, err := notifier.Notify(ctx, &evsservice.EvsCommitted{
		RepoId:        repoId,
		RefId:         refId,
		RepoNetworkId: world.NetworkId,
		Head:          &evsservice.EvsStoredHead{Head: &protocol.EvsHead{Version: version, PushId: sidecar.NewId().Bytes()}},
		Statement:     &sidecar.EvsStatement{Push: &protocol.EvsPush{}},
		SeenAt:        clock.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return sequence
}

// A world on a Net of its own, both closed with t, and the Net's clock.
func storageHintNetWorld(t *testing.T, members ...string) (*sidecartest.StorageSocketWorld, *sidecartest.FakeClock) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world := sidecartest.NewStorageSocketWorld(t, net, &sidecartest.StorageSocketWorldSettings{Members: members})
	t.Cleanup(world.Close)
	return world, net.Clock()
}

func TestStorageHintNetCommitReachesTheSubscriber(t *testing.T) {
	world, clock := storageHintNetWorld(t, "desktop")
	ctx := storageSocketNetContext(t)
	device := storageHintNetDeviceOf(t, ctx, world, world.Device("desktop"), true)
	device.await(t, ctx, "the reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })

	repoId, refId := sidecar.NewId(), sidecar.NewId()
	notifier := storageHintNetNotifier(t, ctx, world, clock, device, repoId)
	committedAt := clock.Now()
	sequence := storageHintNetCommit(t, ctx, notifier, world, clock, repoId, refId, 1)
	if sent, _ := notifier.Sent(); sent != 1 {
		t.Fatalf("the notifier sent %d hints", sent)
	}
	// the stream's batch ends 100 ms on
	clock.Advance(100 * time.Millisecond)
	notice := device.notice(t, ctx)
	if notice.Topic != sidecar.PushTopicEvs(repoId) || notice.Version != sequence || notice.Resync || notice.Kind != uint32(protocol.MessageType_EVS_HEAD_CHANGED) {
		t.Fatalf("the commit's notice %+v, want %s at %d", notice, sidecar.PushTopicEvs(repoId), sequence)
	}
	delta := &protocol.EvsHeadChanged{}
	if err := proto.Unmarshal(notice.Hint, delta); err != nil || sidecar.Id(delta.GetRefId()) != refId || delta.GetVersion() != 1 {
		t.Fatalf("the commit's delta %+v, %v", delta, err)
	}
	if elapsed := clock.Now().Sub(committedAt); 2*time.Second <= elapsed {
		t.Fatalf("the commit reached the subscriber in %s", elapsed)
	}
	if stats, _ := device.dialer.Stats(); stats.OpenCount != 1 || stats.HintCount != 1 || stats.LostCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestStorageHintNetReconnectResetCarriesWhatMoved(t *testing.T) {
	world, clock := storageHintNetWorld(t, "desktop", "laptop")
	ctx := storageSocketNetContext(t)
	router := world.Service.Push()
	device := storageHintNetDeviceOf(t, ctx, world, world.Device("desktop"), true)
	device.await(t, ctx, "the first reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	repoId := sidecar.NewId()
	repo := sidecar.PushTopicEvs(repoId)

	// the device lets its stream go, and the holder goes away
	device.dialer.Close()
	world.Unlisten()
	// what moves meanwhile: a commit of a repo the device leases, and the log's next entry
	notifier := storageHintNetNotifier(t, ctx, world, clock, device, repoId)
	sequence := storageHintNetCommit(t, ctx, notifier, world, clock, repoId, sidecar.NewId(), 4)
	world.Revoke(world.Device("laptop"))
	tip := world.Store.Tip()
	router.LogLanded(ctx, world.NetworkId, tip, world.Store.State(), world.Store.Entry(tip.GetVersion()))
	if router.TeamVersion() != tip.GetVersion() {
		t.Fatalf("team %d, the log's tip %d", router.TeamVersion(), tip.GetVersion())
	}

	// a stream dialed while the holder is away: the link goes offline, and the dialer waits on it
	changed := device.link.Changed()
	device.keep(t, ctx)
	device.await(t, ctx, "the dial while away", func(stats sidecar.StorageHintDialerStats) bool { return stats.DialErrorCount == 1 })
	select {
	case <-changed:
	case <-ctx.Done():
		t.Fatal("the link never went offline")
	}
	if !device.link.Offline() {
		t.Fatal("the link is online with the holder away")
	}
	// back: the person's retry finds it, and the reconnect's reset carries what moved
	if err := world.Listen(ctx); err != nil {
		t.Fatal(err)
	}
	if err := device.link.Retry(ctx); err != nil {
		t.Fatalf("Retry with the holder back: %v", err)
	}
	device.await(t, ctx, "the reconnect's reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	moved := map[string]sidecar.PushNotice{}
	for range 2 {
		notice := device.notice(t, ctx)
		moved[notice.Topic] = notice
	}
	if notice := moved[repo]; notice.Version != sequence || !notice.Resync {
		t.Fatalf("the reset's %s: %+v, want %d", repo, notice, sequence)
	}
	if notice := moved[sidecar.PushTopicTeam]; notice.Version != tip.GetVersion() || !notice.Resync {
		t.Fatalf("the reset's team: %+v, want %d", notice, tip.GetVersion())
	}

	// team never lowered: an older position gives nothing, so the next notice is the next commit's
	router.LogLanded(ctx, world.NetworkId, &bridge.AuthPin{Version: tip.GetVersion() - 1}, nil, nil)
	clock.Advance(100 * time.Millisecond)
	next := storageHintNetCommit(t, ctx, notifier, world, clock, repoId, sidecar.NewId(), 5)
	clock.Advance(100 * time.Millisecond)
	if notice := device.notice(t, ctx); notice.Topic != repo || notice.Version != next || notice.Resync {
		t.Fatalf("after an older position: %+v, want %s at %d", notice, repo, next)
	}
	if router.TeamVersion() != tip.GetVersion() {
		t.Fatalf("team %d after an older position, %d before", router.TeamVersion(), tip.GetVersion())
	}
}

func TestStorageHintNetOverflowClosesTheStream(t *testing.T) {
	world, _ := storageHintNetWorld(t, "desktop")
	ctx := storageSocketNetContext(t)
	router := world.Service.Push()
	device := storageHintNetDeviceOf(t, ctx, world, world.Device("desktop"), true)
	device.await(t, ctx, "the first reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 1 })
	repo := sidecar.PushTopicEvs(sidecar.NewId())

	// the clock stands, so the batch never goes: the hint past StreamQueueMaxCount ends the stream
	queueCount := sidecar.DefaultSidecarStorageSettings().Hints.StreamQueueMaxCount
	for version := uint64(1); version <= uint64(queueCount)+1; version += 1 {
		if err := router.Hint(ctx, device.clientIds(), &sidecar.ClientHint{Topic: repo, Version: version, Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED)}); err != nil {
			t.Fatal(err)
		}
	}
	if stats := router.Stats(); stats.ResetCount != 1 {
		t.Fatalf("router stats %+v", stats)
	}
	// the device opens another at once, whose reset carries the newest version
	device.await(t, ctx, "the next stream's reset", func(stats sidecar.StorageHintDialerStats) bool { return stats.ResetCount == 2 })
	if notice := device.notice(t, ctx); notice.Topic != repo || notice.Version != uint64(queueCount)+1 || !notice.Resync {
		t.Fatalf("the next reset's notice %+v", notice)
	}
	if stats, _ := device.dialer.Stats(); stats.OpenCount != 2 || stats.LostCount != 1 || stats.HintCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}
