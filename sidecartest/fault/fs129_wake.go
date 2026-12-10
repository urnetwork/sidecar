//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-129's wakes case at T2 (D-PROTO-24, §6.8's Local stores, §18.7's Community wakes; owner decision 816): the holder
// I's evs commit reaches phone P, whose app sleeps with its lease live and its hints stream to I closed, through POST
// /sidecar/hint. I's wake (Sidecar.StorageWake) asks api for P's sidecar, api's hint script and evs-class enqueue run
// for P's client, queueing the wake §19.4's push sender sends, and P, woken, reopens its stream and reads the commit in
// its reset:
//
//	setup     fs129.go's world, P a member, the holder listening
//	phone     P keeps its one hints stream through its link (StorageHolderLink.KeepHints), read into its generation's
//	          push feed through a holder lane, and leases the whole of a repo; evs's notifier on the held store hints
//	          through StorageWakePush, the store's router with I's wake
//	api       the Net's api serves POST /sidecar/hint over a waking writer on the Net's hint state, and P's client
//	          holds a synthetic APNs token there
//	phone     P's stream goes, as an app the system suspends loses it
//	holder    its side of P's stream ends, held at storage_stream.open.after: the router holds no stream of P's
//	evs       released, commit 1: the router's table takes it with no stream of P's open, and I's wake keeps P's
//	          item, its batch's timer armed
//	          WakeBatchInterval on
//	api       I's one call, one item: P's sidecar, evs:<repo>, commit 1's push sequence and EVS_HEAD_CHANGED, nothing
//	          else, answered 200 for P's client. The Net's hint state holds the sequence for P's client, and the wake
//	          queue one entry for it, of the class evs at the sequence, due at once since no publisher keeps P's
//	          client live: what §19.4's push sender reads and sends to P's token, the class and the version alone (WK4)
//	phone     woken, P's next stream: its reset carries commit 1, a resync notice at its push sequence
//
// The push sender itself does not run here: its read and claim barriers key their sites by the shard's stream,
// {wakeq_<n>}, which the barrier rule refuses as no opaque id, so under a Net's driver it fails the schedule at its
// first read, and the sender is not this case's to change. What it does with the entry, one submission to P's token
// carrying the class and the version alone, sidecartest's TestFakeApiSidecarHintWakesASleepingPhoneThroughThePushSender
// proves from a holder's wake through this route, and FS-36's tests (fs36_test.go) for every wake. fs129_wake_test.go
// runs the schedule fixed, in the order written. The explorer's other orders, every write's lost response and the
// child processes (RunRegisteredClause) are the review phase's, as the row's own are (fs129.go's header), and so is
// the case's T3 run on server's route. The row's invariant, FS-129/no-token, is checked after every step.

package fault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/pushservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs129WakesSleepingPhone = RegisterClause("FS-129", "wakes", "sleeping phone", Fs129SleepingPhone)

// The member whose app sleeps.
const fs129WakePhone = "phone"

// The world: fs129_hints.go's, P in its desktop's place, the holder's wake, and api's side of it.
type fs129WakeWorld struct {
	fs129HintsWorld
	// the holder's storage settings, its wake and the Push evs hints through
	storage *sidecar.SidecarStorageSettings
	wake    *sidecar.StorageWake
	push    *sidecar.StorageWakePush
	// api's route and its wake queue's settings
	route *sidecartest.FakeApiSidecarHintRoute
	queue *pushservice.WakeQueueSettings
}

// P's lane, subscribed to evs:, its link and its lease; evs's notifier on the held store through the holder's wake;
// then P's first stream.
func (self *fs129WakeWorld) keepHints(ctx context.Context, net *Net) error {
	device := self.socket.Device(fs129WakePhone)
	component := &fs129HintsComponent{envs: make(chan *sidecar.SidecarEnv, 1)}
	remove, err := device.Sidecar().AddComponent(component)
	if err != nil {
		return err
	}
	self.removes = append(self.removes, remove)
	select {
	case self.env = <-component.envs:
	case <-ctx.Done():
		return fmt.Errorf("the phone's component never attached: %w", ctx.Err())
	}
	if self.lane, err = self.env.Subprotocol.HolderLane(self.socket.Holder.Identity.SidecarId); err != nil {
		return err
	}
	notices := make(chan sidecar.PushNotice, 64)
	self.notices = notices
	remove, err = self.env.Subprotocol.Subscribe(sidecar.PushTopicEvsPrefix, func(notice sidecar.PushNotice) {
		// a callback must not block: a notice past the buffer is dropped, and the wait for it fails
		select {
		case notices <- notice:
		default:
		}
	})
	if err != nil {
		return err
	}
	self.removes = append(self.removes, remove)
	if self.link, err = self.socket.Link(device); err != nil {
		return err
	}

	identity := self.env.Identity
	holder := sidecar.EvsKeyId(identity.ClientId) + "." + sidecar.EvsKeyId(identity.SidecarId)
	now := net.Clock().Now()
	redis := self.socket.Service.Host().Redis
	reply, err := redis.RunScript(ctx, evsservice.LeasePutScript, []string{evsservice.LeaseKey(self.repoId), evsservice.LeaseVersionKey(self.repoId)}, []string{
		strconv.FormatInt(now.UnixMilli(), 10), holder, "1000", strconv.FormatInt(time.Hour.Milliseconds(), 10),
		holder + "|*|1|", strconv.FormatInt(now.Add(time.Hour).UnixMilli(), 10),
	})
	if err != nil || reply.Integer != 1 {
		return fmt.Errorf("the phone's lease: %+v, %v", reply, err)
	}
	self.wake = self.socket.Holder.Sidecar().StorageWake(self.storage)
	if self.wake == nil {
		return errors.New("the holder made no wake")
	}
	self.push = sidecar.NewStorageWakePush(self.socket.Service.Push(), self.wake, self.storage)
	views := &fs129HintsViews{networkId: self.socket.NetworkId, reader: identity.SidecarId}
	self.notifier = evsservice.NewEvsHintNotifier(net.Context(), net.Clock(), redis, self.push, views, sidecar.NewNoopLogger())
	return self.open(ctx, net)
}

// api's route over a waking writer on the Net's hint state, and P's token.
func (self *fs129WakeWorld) serveHints(ctx context.Context, net *Net) error {
	api, err := net.Api()
	if err != nil {
		return err
	}
	// the Net's hint state, pushservice's scripts registered on it
	if _, err := net.HintWriter(); err != nil {
		return err
	}
	redis := net.Fakes().Redis
	self.queue = pushservice.DefaultWakeQueueSettings()
	enqueuer, err := pushservice.NewWakeEnqueuer(redis, self.queue, net.Clock(), func() bool { return true }, nil)
	if err != nil {
		return err
	}
	writer, err := pushservice.NewWakingHintWriter(redis, nil, nil, nil, enqueuer)
	if err != nil {
		return err
	}
	if self.route, err = api.ServeSidecarHint(writer, nil); err != nil {
		return err
	}
	clientId := connect.Id(self.env.Identity.ClientId)
	t0, err := pushservice.ReadWakeTokenTime(ctx, redis, clientId)
	if err != nil {
		return err
	}
	row := &pushservice.WakeTokenRow{ClientId: clientId, Revision: 1, Platform: pushservice.WakePlatformApns, Token: "synthetic-apns-token-" + clientId.String()[:8]}
	if applied, err := pushservice.ApplyWakeToken(ctx, redis, row, t0, time.Minute); err != nil || applied != pushservice.WakeTokenApplied {
		return fmt.Errorf("the phone's token apply answered %q: %v", applied, err)
	}
	return nil
}

// How many of pending fall at at.
func fs129WakeTimerCount(pending []time.Time, at time.Time) int {
	count := 0
	for _, timer := range pending {
		if timer.Equal(at) {
			count += 1
		}
	}
	return count
}

// Commit 1 with P asleep: the router's table takes its hint, and the holder's wake keeps P's item, its batch's timer
// armed when this returns.
func (self *fs129WakeWorld) commitAsleep(ctx context.Context, net *Net) error {
	clock := net.Clock()
	at := clock.Now().Add(self.storage.Hints.WakeBatchInterval)
	pending, _ := clock.WatchTimers()
	armedCount := fs129WakeTimerCount(pending, at)
	if err := self.commit(ctx, net); err != nil {
		return err
	}
	for {
		stats, changed := self.wake.Stats()
		if stats.PendingCount == 1 {
			break
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("the holder's wake kept no item for the phone: %+v: %w", stats, ctx.Err())
		}
	}
	for {
		pending, added := clock.WatchTimers()
		if armedCount < fs129WakeTimerCount(pending, at) {
			return nil
		}
		select {
		case <-added:
		case <-ctx.Done():
			return fmt.Errorf("the holder's wake armed no batch: %w", ctx.Err())
		}
	}
}

// I's one call reached api, which hinted P's client and queued its wake: see the file header's api row.
func (self *fs129WakeWorld) woken(ctx context.Context, net *Net) error {
	for {
		stats, changed := self.wake.Stats()
		if stats.CallCount == 1 {
			if stats.ItemCount != 1 || stats.RefusedItemCount != 0 || stats.RateLimitedCount != 0 || stats.FailedCount != 0 || stats.DroppedCount != 0 || stats.PendingCount != 0 {
				return fmt.Errorf("the holder's wake %+v", stats)
			}
			break
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("the holder's wake never counted its call: %+v, %d items at api: %w", stats, len(self.route.Hinted()), ctx.Err())
		}
	}
	if len(self.commits) != 1 {
		return fmt.Errorf("commits %+v", self.commits)
	}
	sequence := self.commits[0].sequence
	identity := self.env.Identity
	want := sidecar.NewSidecarHintItem(identity.SidecarId, self.repoId, sequence)
	items := self.route.Items()
	if len(items) != 1 || *items[0] != *want {
		return fmt.Errorf("api took %d items, not one for the phone's sidecar at %d", len(items), sequence)
	}
	hinted := self.route.Hinted()
	if len(hinted) != 1 || hinted[0].Status != http.StatusOK || hinted[0].ClientId != identity.ClientId {
		return fmt.Errorf("api answered %d items, not 200 for the phone's client", len(hinted))
	}
	clientId := connect.Id(identity.ClientId)
	versions, err := net.HintVersions(ctx, clientId)
	if err != nil {
		return err
	}
	if versions[sidecar.PushTopicEvs(self.repoId)] != sequence {
		return fmt.Errorf("the hint state holds %d for the repo, not %d", versions[sidecar.PushTopicEvs(self.repoId)], sequence)
	}
	shardKey := pushservice.WakeQueueKey(pushservice.WakeQueueShard(clientId, self.queue.ShardCount))
	entries, err := net.Fakes().Redis.StreamRange(ctx, shardKey, "", 1000)
	if err != nil {
		return err
	}
	wakes := []*pushservice.WakeEntry{}
	for _, streamEntry := range entries {
		entry, err := pushservice.ParseWakeEntry(streamEntry)
		if err != nil {
			return err
		}
		if entry.ClientId == clientId {
			wakes = append(wakes, entry)
		}
	}
	if len(wakes) != 1 {
		return fmt.Errorf("%d wakes queued for the phone", len(wakes))
	}
	if wake := wakes[0]; wake.TopicClass != "evs" || wake.Version != sequence || wake.DueMs != net.Clock().Now().UnixMilli() {
		return fmt.Errorf("the phone's wake of class %q at %d, due %d", wake.TopicClass, wake.Version, wake.DueMs)
	}
	return nil
}

// The last step: the wake, then fs129_hints.go's.
func (self *fs129WakeWorld) closeWake() *Step {
	closeHints := self.closeHints().Action
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		self.wake.Close()
		return closeHints(ctx, net)
	}}
}

// See the file header.
func Fs129SleepingPhone(_ *Net) *Schedule {
	world := &fs129WakeWorld{
		fs129HintsWorld: fs129HintsWorld{
			fs129World: fs129World{settings: &sidecartest.StorageSocketWorldSettings{Members: []string{fs129WakePhone}}},
			repoId:     fs129HintsId("wake repo"),
		},
		storage: sidecar.DefaultSidecarStorageSettings(),
	}
	// the holder's side of a hints stream, its router stream closed: P's, the one hints stream that ends before the last
	// step
	streamEnded := sidecartest.BarrierSite("storage_stream.open.after", protocol.StoreOpenKind_STORE_OPEN_HINTS.String())
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "phone", Action: world.act(world.keepHints)},
			{Actor: "api", Action: world.act(world.serveHints)},
			{Actor: "phone", Action: world.act(world.dropHints)},
			{Actor: "holder", Await: streamEnded},
			{Actor: "evs", Release: []string{streamEnded}, Action: world.act(world.commitAsleep)},
			{Advance: world.storage.Hints.WakeBatchInterval},
			{Actor: "api", Action: world.act(world.woken)},
			{Actor: "phone", Action: world.act(world.resetCarries)},
			world.closeWake(),
		},
		Check: []Invariant{world.noTokenCrossed()},
		// its Sidecars' connect clients run on the fake contract issuer, so it names T3, as its row does (Q-TEST-1); the
		// clause itself runs on T2 alone, registered with no T3 package
		Tiers: []Tier{TierT2, TierT3},
	}
}
