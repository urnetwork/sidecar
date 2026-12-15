//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-129's hints clause at T2 (§9.9's kind 2, §6.8's Local stores, §22.5's "hints after a reconnect"; S14's "I's hint
// reaching P on its open hints stream"): the holder I's evs commit, through evs's own EvsHintNotifier over the held
// store's memory and router, reaches device D's subscriber, whether D's hints stream is open as the hint lands or not:
//
//	setup     fs129.go's world, D a member, the holder listening
//	desktop   D keeps its one hints stream through its link (StorageHolderLink.KeepHints), read into its generation's
//	          push feed through a holder lane, and leases the whole of a repo as POST /evs/v1/subscriptions writes it
//	evs       commit 1's hint held at storage_push.hint.before, before the router's table takes it
//	desktop   D's stream goes, as a device backgrounded lets it
//	evs       the hint released: the table takes it with no stream of D's open
//	desktop   D's next stream: its reset carries commit 1, a resync notice at its push sequence
//	evs       100 ms on, past the notifier's interval a repo, commit 2 on the open stream, and 100 ms on, its batch
//	desktop   commit 2's hint itself, its kind and delta, under 2 s of the fake clock from the commit
//
// fs129_hints_test.go runs the schedule fixed, in the order written, which holds commit 1 across D's stream going and
// its next opening, the case §22.5 names. The explorer's other orders, every write's lost response and the child
// processes (RunRegisteredClause) are the review phase's, as the row's own are (fs129.go's header). The row's
// invariant, FS-129/no-token, is checked after every step.

package fault

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs129HintsReachTheDevice = RegisterClause("FS-129", "", "hints reach the device", Fs129Hints)

// The world: fs129.go's, and D's hints.
type fs129HintsWorld struct {
	fs129World
	repoId sidecar.Id

	env      *sidecar.SidecarEnv
	removes  []func()
	lane     *sidecar.PushHolderLane
	notices  chan sidecar.PushNotice
	link     *sidecar.StorageHolderLink
	dialer   *sidecar.StorageHintDialer
	notifier *evsservice.EvsHintNotifier
	// each commit's push sequence and when step 8 saw it, in order
	commits []fs129HintsCommit
}

type fs129HintsCommit struct {
	sequence uint64
	seenAt   time.Time
}

// A component handing over each generation's env as it attaches.
type fs129HintsComponent struct {
	envs chan *sidecar.SidecarEnv
}

func (self *fs129HintsComponent) Name() string {
	return "fs129-hints"
}

func (self *fs129HintsComponent) Attach(env *sidecar.SidecarEnv) error {
	select {
	case self.envs <- env:
	default:
	}
	return nil
}

func (self *fs129HintsComponent) Close() {
}

// evs's views of the network: a state whose every repo D's sidecar reads.
type fs129HintsViews struct {
	networkId sidecar.Id
	reader    sidecar.Id
}

func (self *fs129HintsViews) View(networkId sidecar.Id) (sidecar.GkmAuthView, evsservice.EvsAuthAnswer) {
	if networkId != self.networkId {
		return nil, evsservice.EvsAuthDenied
	}
	return &fs129HintsReaders{readers: []sidecar.Id{self.reader}}, evsservice.EvsAuthAllowed
}

// The readers of every repo; step 8's match asks the state nothing else.
type fs129HintsReaders struct {
	sidecar.GkmAuthView
	readers []sidecar.Id
}

func (self *fs129HintsReaders) RepoReaders(repoId sidecar.Id) []sidecar.Id {
	return self.readers
}

// An action on the world with the Net, its waits bounded and a failure the world raises its error.
func (self *fs129HintsWorld) act(body func(ctx context.Context, net *Net) error) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		ctx, cancel := context.WithTimeout(ctx, sidecartest.Scaled(fs129StepTimeout))
		defer cancel()
		return fsTeamCatch(func() error {
			return body(ctx, net)
		})
	}
}

// D's lane, subscribed to evs:, its link, its lease and evs's notifier on the holder; then its first stream.
func (self *fs129HintsWorld) keepHints(ctx context.Context, net *Net) error {
	device := self.socket.Device("desktop")
	component := &fs129HintsComponent{envs: make(chan *sidecar.SidecarEnv, 1)}
	remove, err := device.Sidecar().AddComponent(component)
	if err != nil {
		return err
	}
	self.removes = append(self.removes, remove)
	select {
	case self.env = <-component.envs:
	case <-ctx.Done():
		return fmt.Errorf("desktop's component never attached: %w", ctx.Err())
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
		return fmt.Errorf("desktop's lease: %+v, %v", reply, err)
	}
	views := &fs129HintsViews{networkId: self.socket.NetworkId, reader: identity.SidecarId}
	self.notifier = evsservice.NewEvsHintNotifier(net.Context(), net.Clock(), redis, self.socket.Service.Push(), views, sidecar.NewNoopLogger())
	return self.open(ctx, net)
}

// D's next hints stream, its reset read.
func (self *fs129HintsWorld) open(ctx context.Context, net *Net) error {
	dialer, err := self.link.KeepHints(net.Context(), self.lane, nil)
	if err != nil {
		return err
	}
	self.dialer = dialer
	for {
		stats, changed := dialer.Stats()
		if stats.ResetCount == 1 {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("desktop's hints stream gave no reset: %+v, %w", stats, ctx.Err())
		}
	}
}

// D's stream goes.
func (self *fs129HintsWorld) dropHints(ctx context.Context, net *Net) error {
	self.dialer.Close()
	return nil
}

// A commit of the repo, as evs's step 8 hands it to its notifier.
func (self *fs129HintsWorld) commit(ctx context.Context, net *Net) error {
	version := uint64(len(self.commits) + 1)
	seenAt := net.Clock().Now()
	sequence, err := self.notifier.Notify(ctx, &evsservice.EvsCommitted{
		RepoId:        self.repoId,
		RefId:         fs129HintsId("ref"),
		RepoNetworkId: self.socket.NetworkId,
		Head:          &evsservice.EvsStoredHead{Head: &protocol.EvsHead{Version: version, PushId: fs129HintsId("push " + strconv.FormatUint(version, 10)).Bytes()}},
		Statement:     &sidecar.EvsStatement{Push: &protocol.EvsPush{}},
		SeenAt:        seenAt,
	})
	if err != nil {
		return err
	}
	self.commits = append(self.commits, fs129HintsCommit{sequence: sequence, seenAt: seenAt})
	return nil
}

// The next notice of the repo.
func (self *fs129HintsWorld) notice(ctx context.Context) (sidecar.PushNotice, error) {
	for {
		select {
		case notice := <-self.notices:
			if notice.Topic == sidecar.PushTopicEvs(self.repoId) {
				return notice, nil
			}
		case <-ctx.Done():
			return sidecar.PushNotice{}, fmt.Errorf("no notice of the repo: %w", ctx.Err())
		}
	}
}

// D's next stream opens, and its reset carries commit 1.
func (self *fs129HintsWorld) resetCarries(ctx context.Context, net *Net) error {
	if err := self.open(ctx, net); err != nil {
		return err
	}
	notice, err := self.notice(ctx)
	if err != nil {
		return err
	}
	if len(self.commits) != 1 || notice.Version != self.commits[0].sequence || !notice.Resync {
		return fmt.Errorf("the next stream's reset gave %+v for commits %+v", notice, self.commits)
	}
	return nil
}

// Commit 2's hint reaches D on its open stream, under 2 s of the fake clock.
func (self *fs129HintsWorld) hintReached(ctx context.Context, net *Net) error {
	notice, err := self.notice(ctx)
	if err != nil {
		return err
	}
	if len(self.commits) != 2 || notice.Version != self.commits[1].sequence || notice.Resync || notice.Kind != uint32(protocol.MessageType_EVS_HEAD_CHANGED) {
		return fmt.Errorf("commit 2's notice %+v for commits %+v", notice, self.commits)
	}
	delta := &protocol.EvsHeadChanged{}
	if err := proto.Unmarshal(notice.Hint, delta); err != nil || delta.GetVersion() != 2 || sidecar.Id(delta.GetRefId()) != fs129HintsId("ref") {
		return fmt.Errorf("commit 2's delta %+v, %v", delta, err)
	}
	if elapsed := net.Clock().Now().Sub(self.commits[1].seenAt); 2*time.Second <= elapsed {
		return fmt.Errorf("commit 2 reached desktop in %s", elapsed)
	}
	stats, _ := self.dialer.Stats()
	if stats.HintCount != 1 || stats.LostCount != 0 {
		return fmt.Errorf("desktop's stream: %+v", stats)
	}
	return nil
}

// The last step: D's link, which ends its stream, and its component, then the world.
func (self *fs129HintsWorld) closeHints() *Step {
	closeWorld := self.close().Action
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		if self.link != nil {
			self.link.Close()
		}
		for _, remove := range self.removes {
			remove()
		}
		return closeWorld(ctx, net)
	}}
}

// An id of the schedule's, the same on every build, so the barrier site naming the repo's topic is.
func fs129HintsId(label string) sidecar.Id {
	sum := sha256.Sum256([]byte("urnetwork-sidecar-test/fs129-hints/" + label))
	var id sidecar.Id
	copy(id[:], sum[:])
	return id
}

// See the file header.
func Fs129Hints(_ *Net) *Schedule {
	world := &fs129HintsWorld{
		fs129World: fs129World{settings: &sidecartest.StorageSocketWorldSettings{Members: []string{"desktop"}}},
		repoId:     fs129HintsId("repo"),
	}
	held := sidecartest.BarrierSite("storage_push.hint.before", sidecar.PushTopicEvs(world.repoId))
	return &Schedule{
		Id: "FS-129",
		Steps: []*Step{
			world.setup(),
			{Actor: "desktop", Action: world.act(world.keepHints)},
			{Actor: "evs", Await: held, Action: world.act(world.commit)},
			{Actor: "desktop", Action: world.act(world.dropHints)},
			{Actor: "evs", Release: []string{held}, Join: true},
			{Actor: "desktop", Action: world.act(world.resetCarries)},
			{Advance: 100 * time.Millisecond},
			{Actor: "evs", Action: world.act(world.commit)},
			{Advance: 100 * time.Millisecond},
			{Actor: "desktop", Action: world.act(world.hintReached)},
			world.closeHints(),
		},
		Check: []Invariant{world.noTokenCrossed()},
		// its Sidecars' connect clients run on the fake contract issuer, so it names T3, as its row does (Q-TEST-1); the
		// clause itself runs on T2 alone, registered with no T3 package
		Tiers: []Tier{TierT2, TierT3},
	}
}
