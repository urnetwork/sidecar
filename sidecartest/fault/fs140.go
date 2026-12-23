// FS-140 (§22.8; §6, §7; owner decision 816; D-PROTO-23, D-PROTO-26; FI-10): HeadCheck on a Community store whose
// holder lies, on T2, between sidecars' real connect clients on the Net (sidecartest/headcheck_net.go). The store's
// holder H sequences its log on two ConfigSequencer cores (sidecartest.FakeHeadCheckHolder), every append landing on
// both until H lies; the admission world's network starts on it. Each device of the store, H's own sidecar h among
// them, is admitted to that log by its owner and follows it through H's log routes (D-PROTO-23) with TEAM-M2-10's
// ConfigClient, the auth source its HeadCheck compares, reading the core H shows it as the caller its stream proved,
// h in process. Every schedule starts with h, desktop d and phone p, and third device w where named, witnessing one
// another at H's tip n, the holder among the witnesses; FI-10's oracle reads every device after each step.
//
//   - Fs140LyingHolder (the row's registered case): H sequences statement S to d, and to w and h, and S' to p at
//     n+1. At their next HeadCheck, direct and again through a third device, w, which H showed d's log, each side
//     reports FORK with both A_{n+1}, its own first and naming its peer, raises head_alarm, stops sealing, and
//     refreshes no witnessed_at, which stays the witness at n;
//   - Fs140HonestHolder, its twin: an honest H sequences S to every device, and h, d and p witness one another at
//     n+1, the holder among them;
//   - Fs140Withheld: H withholds n+1 from d alone: past HeadCheckFetchTimeout, d's proof request to p, a third
//     device, verifies, PROOF OF WITHHOLDING, and d stops sealing at once, p never its witness meanwhile;
//   - Fs140RelayedProof and Fs140RelayedUnverified, FS-17's proven and relay cases with H in api's place: H
//     withholds n+1 from d and w, and the server drops w-p. d's proof request to p verifies, so d sends the tip as
//     proven, and w, past its own fetch timeout, verifies the proof d serves and stops at once; or the server drops
//     d's request too, so d holds the tip UNVERIFIED with p its claimant and sends it as unverified, and w holds the
//     relayed copy, each alarming, neither counting the other, and neither stopping before the witness bound;
//   - Fs140Rollback: d, whose authlog/ holds its pin n+1 and nothing it can stand on, restarts while H serves it a log
//     ending at n: the start is refused as a rollback (ErrConfigBelowPin), so d stands at no state below its pin and
//     witnesses no one, and a minute on, H still naming n its newest entry, d raises one rollback head_alarm, until H
//     serves the whole log again and d and p witness each other at n+1;
//   - Fs140RollbackKeptLog: the same with the log and rows d kept (§7.9's retain row): d stands at n+1 on them, takes
//     nothing of H's shorter log, raises the same one alarm a minute on, and d and p go on witnessing each other at
//     n+1;
//   - Fs140Island: island device x, its own holder, its log its own under the one network_id, paired with the store
//     (capability bit 5) and holding a ref d and p hold: d and x exchange both ways and compare no log, their auth
//     pins different at every position both keep, so no fork, no UNVERIFIED pin and no witness either way, while d
//     and p witness each other at the store's tip.
//
// The exhaustive schedules wait for the review phase. The row is forged, H lying, so every schedule runs on T2 alone and
// names the honest holder as its twin, which carries T3.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs140 = Register("FS-140", "", []Tier{TierT2}, Twin(Fs140LyingHolder, Fs140HonestHolder))

// A group, a repo and a ref the store's devices, and the island's, share.
var (
	fs140GroupId = sidecar.Id{0x47, 0x01, 0x40}
	fs140RepoId  = sidecar.Id{0x52, 0x01, 0x40}
	fs140RefId   = sidecar.Id{0x46, 0x01, 0x40}
)

// The world one FS-140 schedule builds in its first step and its later steps read.
type fs140World struct {
	admission *sidecartest.AdmissionNet
	holder    *sidecartest.FakeHeadCheckHolder
	headCheck *sidecartest.HeadCheckNet
	// by device name: the auth source its HeadCheck compares, what H shows it, its authlog/, and its follower now
	slots   map[string]*sidecartest.HeadCheckAuthSlot
	views   map[string]*sidecartest.FakeHeadCheckHolderView
	stores  map[string]*sidecartest.FakeStore
	clients map[string]*sidecar.ConfigClient
	// every follower made, restarts included, which the last step closes
	followers []*sidecar.ConfigClient
	// the pin every device last witnessed every other at, and when
	witnessed   *bridge.AuthPin
	witnessedAt time.Time
	// each device's A_{n+1}, once H sequenced n+1
	pins map[string]*bridge.AuthPin
	// the devices whose authlog/ has room for their pin alone
	pinAlone map[string]bool

	alarmsLock sync.Mutex
	// by device name, the head_alarms its followers raised, restarts included
	alarms map[string][]sidecar.SidecarEvent
}

func newFs140World() *fs140World {
	return &fs140World{
		slots:   map[string]*sidecartest.HeadCheckAuthSlot{},
		views:   map[string]*sidecartest.FakeHeadCheckHolderView{},
		stores:  map[string]*sidecartest.FakeStore{},
		clients: map[string]*sidecar.ConfigClient{},
		pins:    map[string]*bridge.AuthPin{},

		pinAlone: map[string]bool{},
		alarms:   map[string][]sidecar.SidecarEvent{},
	}
}

// Checks that name's followers raised the rollback head_alarms of wants and no other alarm: each with name's pin and
// the tip H named, the witnessed one.
func (self *fs140World) expectRollbackAlarms(name string, want int) error {
	self.alarmsLock.Lock()
	defer self.alarmsLock.Unlock()
	if len(self.alarms[name]) != want {
		return fmt.Errorf("%s's follower raised %d alarms, want %d: %+v", name, len(self.alarms[name]), want, self.alarms[name])
	}
	for _, alarm := range self.alarms[name] {
		if alarm.HeadAlarm != sidecar.SidecarHeadAlarmRollback {
			return fmt.Errorf("%s's follower raised %q, not a rollback", name, alarm.HeadAlarm)
		}
		for i, pin := range []*bridge.AuthPin{self.pins[name], self.witnessed} {
			held := &bridge.AuthPin{}
			if err := proto.Unmarshal(alarm.Evidence[i], held); err != nil {
				return err
			}
			if !proto.Equal(held, pin) {
				return fmt.Errorf("%s's rollback alarm names %d, not %d, as its evidence %d", name, held.GetVersion(), pin.GetVersion(), i)
			}
		}
	}
	return nil
}

// One sidecar of the world by name.
func (self *fs140World) side(name string) *sidecartest.HeadCheckSidecar {
	return self.headCheck.Sidecar(name)
}

// A step by actor running body, a failure the admission world raises its error.
func fs140Do(actor string, body func(ctx context.Context, net *Net) error) *Step {
	return &Step{Actor: actor, Action: func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			return body(ctx, net)
		})
	}}
}

// A schedule of steps on world, its id the caller's, forged, with the honest holder as its twin, checked by FI-10
// after every step, and closing the world last.
func fs140Schedule(id string, world *fs140World, steps ...*Step) *Schedule {
	return &Schedule{
		Id:     id,
		Check:  []Invariant{FI(10)},
		Tiers:  []Tier{TierT2},
		Forged: true,
		Twin:   Fs140HonestHolder,
		Steps:  append(steps, fs140Close(world)),
	}
}

// The first step: H's store on the Net's tier, and a sidecar of each name with HeadCheck. Those of store are admitted
// to the store's log by its owner, then each follows it through H's routes, H showing each core 0, h in process. With
// island, x besides: its own holder, its log its own under the one network_id, three entries longer than the store's,
// x's state holding each store device as a paired device of another island and the authority Hello reads admitting x
// with capability bit 5, so the store's devices' sessions with x show it.
func fs140Setup(world *fs140World, store []string, island bool) *Step {
	return fs140Do("setup", func(ctx context.Context, net *Net) error {
		tier, err := net.AdmissionTier()
		if err != nil {
			return err
		}
		holder, err := sidecartest.NewFakeHeadCheckHolder(net.Clock(), tier.Cluster)
		if err != nil {
			return err
		}
		tier.NewApi = func(sidecar.Clock, sidecar.BlobCluster) sidecartest.AdmissionApi {
			return holder
		}
		settings := sidecartest.DefaultAdmissionSuiteSettings()
		// H's cores verify every append
		settings.ForgedAppends = false
		tier.Settings = settings
		world.holder = holder
		world.admission = sidecartest.NewAdmissionNet(fsTeamFailer{}, tier)
		admission := world.admission

		names := slices.Clone(store)
		if island {
			names = append(names, "x")
		}
		auths := []sidecar.HeadCheckAuthSource{}
		for _, name := range names {
			world.slots[name] = sidecartest.NewHeadCheckAuthSlot()
			auths = append(auths, world.slots[name])
		}
		// each HeadCheck on the network the sidecars enroll in, whose binding resolves a claimant once its Hello
		// lapses (a proof request at HeadCheckFetchTimeout, HelloCacheTimeout on): the one network_id on Community,
		// which this world's api keys apart from the store's log
		headCheck, err := net.AddHeadCheckSidecarsOver(net.DefaultNetworkId(), auths, names...)
		if err != nil {
			return err
		}
		world.headCheck = headCheck

		owner := admission.Owner()
		for _, name := range store {
			admission.AdmitSidecar(owner, world.side(name).Sidecar().Identity(), owner.MemberId, 0)
		}
		for _, name := range store {
			side := world.side(name)
			caller := sidecar.ConfigLogCaller{SidecarId: side.SidecarId, IdentityPublicKey: side.Sidecar().Identity().IdentityPublicKey}
			if name == "h" {
				// the holder's own sidecar reads its log in process
				caller = sidecar.ConfigLogCaller{SidecarId: side.SidecarId, InProcess: true}
			}
			world.views[name] = holder.View(admission.NetworkId(), caller, 0)
			world.stores[name] = sidecartest.NewFakeStore()
			if err := fs140Follow(ctx, world, name); err != nil {
				return fmt.Errorf("%s's follower: %w", name, err)
			}
			if pin := world.clients[name].Pin(); !proto.Equal(pin, admission.Tip()) {
				return fmt.Errorf("%s's follower stands at %d, not H's tip %d", name, pin.GetVersion(), admission.Tip().GetVersion())
			}
		}

		if island {
			x := world.side("x")
			islandLog := sidecartest.NewFakeHeadCheckApi(admission.NetworkId())
			islandLog.Append(int(admission.Tip().GetVersion()) + 3)
			auth := sidecartest.NewFakeHeadCheckAuth(x.SidecarId, islandLog)
			if err := auth.ReachFromApi(islandLog.Tip().GetVersion()); err != nil {
				return err
			}
			world.slots["x"].Set(auth)
			for _, name := range store {
				x.Device.Peers.Set(world.side(name).SidecarId, sidecar.HeadCheckPeer{Admitted: true, OtherStore: true})
			}
			headCheck.Authority.EditSidecar(x.SidecarId, func(row *bridge.SidecarRow) {
				row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
			})
		}
		return nil
	})
}

// Makes name's follower over what H shows it and its authlog/, the auth source its HeadCheck compares from now on,
// and runs its first follow, answering that follow's error.
func fs140Follow(ctx context.Context, world *fs140World, name string) error {
	retainedByteCount := sidecar.DefaultConfigClientSettings().RetainedEntryByteCount
	if world.pinAlone[name] {
		retainedByteCount = 1
	}
	client, err := world.admission.StoreFollower(world.views[name], world.stores[name].Root(), retainedByteCount, func(event sidecar.SidecarEvent) {
		world.alarmsLock.Lock()
		defer world.alarmsLock.Unlock()
		if event.Kind == sidecar.SidecarEventHeadAlarm {
			world.alarms[name] = append(world.alarms[name], event)
		}
	})
	if err != nil {
		return err
	}
	world.clients[name] = client
	world.followers = append(world.followers, client)
	world.slots[name].Set(client)
	return client.CatchUp(ctx)
}

// Brings each of names' follower to H's tip as it shows each, which must be want's.
func fs140CatchUp(ctx context.Context, world *fs140World, want func(name string) *bridge.AuthPin, names ...string) error {
	for _, name := range names {
		if err := world.clients[name].CatchUp(ctx); err != nil {
			return fmt.Errorf("%s's follower: %w", name, err)
		}
		if pin := world.clients[name].Pin(); !proto.Equal(pin, want(name)) {
			return fmt.Errorf("%s's follower stands at %d, not %d", name, pin.GetVersion(), want(name).GetVersion())
		}
	}
	return nil
}

// The last step: every follower stops, and the admission world closes.
func fs140Close(world *fs140World) *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		for _, client := range world.followers {
			client.Close()
		}
		if world.admission != nil {
			world.admission.Close()
		}
		return nil
	}}
}

// from runs one exchange with to, which counts as from's witness exactly when witnessed says.
func fs140Exchange(ctx context.Context, world *fs140World, from string, to string, witnessed bool) error {
	counted, err := world.side(from).HeadCheckWith(ctx, world.side(to))
	if err != nil {
		return fmt.Errorf("%s's exchange with %s: %w", from, to, err)
	}
	if counted != witnessed {
		return fmt.Errorf("%s's exchange with %s counted %t, want %t", from, to, counted, witnessed)
	}
	return nil
}

// Each pair of names runs one exchange each way, each counting as a witness exactly when witnessed says.
func fs140Exchanges(ctx context.Context, world *fs140World, witnessed bool, names ...string) error {
	for _, from := range names {
		for _, to := range names {
			if from != to {
				if err := fs140Exchange(ctx, world, from, to, witnessed); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Joins the responder halves each of names still runs, so each one's witness is in, at its exchange's time, before
// the schedule reads it or moves the clock: a responder asks whether an exchange counts off its handler, after the
// initiator has its answer.
func fs140Settle(ctx context.Context, world *fs140World, names ...string) error {
	for _, name := range names {
		if err := world.side(name).AwaitResponders(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Fails unless the newest consistent witness of each of names compared pin, at at.
func fs140ExpectWitnessed(world *fs140World, pin *bridge.AuthPin, at time.Time, names ...string) error {
	for _, name := range names {
		side := world.side(name)
		if !side.Stop.WitnessedAt().Equal(at) || !proto.Equal(side.Stop.WitnessedPin(), pin) {
			return fmt.Errorf("%s witnessed %d at %s, want %d at %s", name, side.Stop.WitnessedPin().GetVersion(), side.Stop.WitnessedAt(),
				pin.GetVersion(), at)
		}
	}
	return nil
}

// A step: each pair of names exchanges each way, every exchange a witness, so each has witnessed H's tip now: the
// world's witness, the holder's among them where h is named. Every responder's half is joined, so no witness of
// this step's lands after a later step moved the clock.
func fs140WitnessTheTip(world *fs140World, names ...string) *Step {
	return fs140Do(names[0], func(ctx context.Context, net *Net) error {
		if err := fs140Exchanges(ctx, world, true, names...); err != nil {
			return err
		}
		if err := fs140Settle(ctx, world, names...); err != nil {
			return err
		}
		world.witnessed = world.clients[names[0]].Pin()
		world.witnessedAt = net.Clock().Now()
		return fs140ExpectWitnessed(world, world.witnessed, world.witnessedAt, names...)
	})
}

// Fails unless sealing in the shared group stops for cause at each of names, or, with cause empty, goes on.
func fs140ExpectSeal(world *fs140World, cause sidecar.HeadStopCause, names ...string) error {
	for _, name := range names {
		err := world.side(name).Stop.SealAllowed(fs140GroupId)
		stopErr := &sidecar.HeadStopError{}
		switch {
		case cause == "" && err != nil:
			return fmt.Errorf("%s stopped sealing: %w", name, err)
		case cause != "" && (!errors.As(err, &stopErr) || stopErr.Cause != cause):
			return fmt.Errorf("%s's seal: %v, want a %s stop", name, err, cause)
		}
	}
	return nil
}

// Fails unless name raised one fork alarm naming each of peers and no other, each carrying name's own A_{n+1}
// first and the peer's second: both A_{n+1}, as §6.4's FORK row reports them.
func fs140ExpectForks(world *fs140World, name string, peers ...string) error {
	alarms := world.side(name).Alarms(sidecar.SidecarHeadAlarmFork)
	if len(alarms) != len(peers) {
		return fmt.Errorf("%s raised %d fork alarms, want one naming each of %v", name, len(alarms), peers)
	}
	for _, peer := range peers {
		peerId := world.side(peer).SidecarId
		index := slices.IndexFunc(alarms, func(alarm sidecar.SidecarEvent) bool {
			return alarm.SidecarId != nil && *alarm.SidecarId == peerId
		})
		if index < 0 {
			return fmt.Errorf("%s raised no fork alarm naming %s", name, peer)
		}
		local, remote := &bridge.AuthPin{}, &bridge.AuthPin{}
		if proto.Unmarshal(alarms[index].Evidence[0], local) != nil || proto.Unmarshal(alarms[index].Evidence[1], remote) != nil {
			return fmt.Errorf("%s's fork alarm naming %s carries no pins", name, peer)
		}
		if !proto.Equal(local, world.pins[name]) || !proto.Equal(remote, world.pins[peer]) {
			return fmt.Errorf("%s's fork alarm naming %s carries %x at %d and %x at %d, not its own A_%d and %s's", name, peer,
				local.GetChain(), local.GetVersion(), remote.GetChain(), remote.GetVersion(), world.pins[name].GetVersion(), peer)
		}
	}
	return nil
}

// Joins every exchange and act each device's HeadCheck still runs, a responder's witness among them, so what each
// holds is final.
func fs140Detach(world *fs140World) {
	for _, side := range world.headCheck.Sidecars() {
		side.Detach()
	}
}

// An admission of a device of the owner's, at the tip, that no one has sequenced: a statement H may sequence.
func fs140Admission(admission *sidecartest.AdmissionNet, label string) []byte {
	owner := admission.Owner()
	device := admission.Device(label, owner.MemberId)
	return admission.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission.Admission(device, nil, false, 0, 0))
}

// A step: H lies at n+1, sequencing S, an admission of one new device, on core 0, which it shows each of shown, and
// S', another's, on core 1, which it shows every other device; each device's follower reads its own, so each of shown
// stands at A_{n+1} and every other at A'_{n+1}.
func fs140Lie(world *fs140World, shown ...string) *Step {
	return fs140Do("holder", func(ctx context.Context, net *Net) error {
		admission := world.admission
		n := admission.Tip().GetVersion()
		statements := [2][]byte{fs140Admission(admission, "fs140 tablet"), fs140Admission(admission, "fs140 watch")}
		world.holder.Split()
		pins := [2]*bridge.AuthPin{}
		for core, statement := range statements {
			pin, err := world.holder.AppendStatementTo(ctx, admission.NetworkId(), core, statement)
			if err != nil {
				return fmt.Errorf("H's core %d at %d: %w", core, n+1, err)
			}
			pins[core] = pin
		}
		if pins[0].GetVersion() != n+1 || pins[1].GetVersion() != n+1 || proto.Equal(pins[0], pins[1]) {
			return fmt.Errorf("H's cores stand at %d and %d, not two A_%d", pins[0].GetVersion(), pins[1].GetVersion(), n+1)
		}
		names := []string{}
		for name, view := range world.views {
			core := 1
			if slices.Contains(shown, name) {
				core = 0
			}
			view.Show(core)
			world.pins[name] = pins[core]
			names = append(names, name)
		}
		slices.Sort(names)
		return fs140CatchUp(ctx, world, func(name string) *bridge.AuthPin { return world.pins[name] }, names...)
	})
}

// A step: an honest H sequences S at n+1 on both cores, and every device but those withheld follows it, each then at
// the one A_{n+1}; each withheld device's follower stays at n, H serving it nothing past n.
func fs140Sequence(world *fs140World, withheld ...string) *Step {
	return fs140Do("holder", func(ctx context.Context, net *Net) error {
		admission := world.admission
		n := admission.Tip()
		for _, name := range withheld {
			world.views[name].ServeThrough(n.GetVersion())
		}
		tip := admission.MustLand(fs140Admission(admission, "fs140 tablet")).Pin
		names := []string{}
		for name := range world.views {
			names = append(names, name)
			world.pins[name] = tip
			if slices.Contains(withheld, name) {
				world.pins[name] = n
			}
		}
		slices.Sort(names)
		return fs140CatchUp(ctx, world, func(name string) *bridge.AuthPin { return world.pins[name] }, names...)
	})
}

// H shows d S and p S' at n+1, and w and h S, w being the third device: d and p meet, then w and p, each exchange
// both ways a minute on, so a refresh would show. Each side of each meeting reports FORK with both A_{n+1}, its own
// first, naming its peer, raises head_alarm, stops sealing in every shared group, and refreshes no witnessed_at, which
// stays the witness at n once every responder's work has ended; h, which met no one, raises nothing.
func Fs140LyingHolder(net *Net) *Schedule {
	world := newFs140World()
	direct := fs140Do("d", func(ctx context.Context, net *Net) error {
		return fs140Exchanges(ctx, world, false, "d", "p")
	})
	direct.Advance = time.Minute
	schedule := fs140Schedule("FS-140", world,
		fs140Setup(world, []string{"h", "d", "p", "w"}, false),
		fs140WitnessTheTip(world, "h", "d", "p", "w"),
		fs140Lie(world, "h", "d", "w"),
		direct,
		fs140Do("w", func(ctx context.Context, net *Net) error {
			return fs140Exchanges(ctx, world, false, "w", "p")
		}),
		fs140Do("d", func(ctx context.Context, net *Net) error {
			fs140Detach(world)
			for name, peers := range map[string][]string{"d": {"p"}, "p": {"d", "w"}, "w": {"p"}, "h": {}} {
				if err := fs140ExpectForks(world, name, peers...); err != nil {
					return err
				}
			}
			if err := fs140ExpectSeal(world, sidecar.HeadStopFork, "d", "p", "w"); err != nil {
				return err
			}
			if err := fs140ExpectSeal(world, "", "h"); err != nil {
				return err
			}
			if now := net.Clock().Now(); !world.witnessedAt.Before(now) {
				return fmt.Errorf("the clock stands at %s, the witness at %s", now, world.witnessedAt)
			}
			return fs140ExpectWitnessed(world, world.witnessed, world.witnessedAt, "h", "d", "p", "w")
		}),
	)
	schedule.Refuses = "each side's peer's A_{n+1} as a fork naming both A_{n+1}, d and p directly and w and p through the third device"
	return schedule
}

// The lying holder's twin, an honest H (§22.8's twins): H sequences S at n+1 to every device, and a minute on h, d
// and p each exchange with each other, every exchange a witness: no alarm, sealing allowed, and each witnessed the
// one A_{n+1} now, the holder among the witnesses. It carries T3 by §22.8's cadence rule.
func Fs140HonestHolder(net *Net) *Schedule {
	world := newFs140World()
	meet := fs140Do("d", func(ctx context.Context, net *Net) error {
		if err := fs140Exchanges(ctx, world, true, "h", "d", "p"); err != nil {
			return err
		}
		fs140Detach(world)
		for _, name := range []string{"h", "d", "p"} {
			if alarms := world.side(name).Alarms(""); len(alarms) != 0 {
				return fmt.Errorf("%s raised %d alarms on one history", name, len(alarms))
			}
		}
		if err := fs140ExpectSeal(world, "", "h", "d", "p"); err != nil {
			return err
		}
		return fs140ExpectWitnessed(world, world.pins["d"], net.Clock().Now(), "h", "d", "p")
	})
	meet.Advance = time.Minute
	schedule := fs140Schedule("FS-140 honest holder", world,
		fs140Setup(world, []string{"h", "d", "p"}, false),
		fs140WitnessTheTip(world, "h", "d", "p"),
		fs140Sequence(world),
		meet,
	)
	schedule.Forged = false
	schedule.Twin = nil
	schedule.Tiers = []Tier{TierT2, TierT3}
	return schedule
}

// A step: name alarms withheld and stops sealing at once, holding p's A_{n+1} as the withheld tip, its follower still
// at n, H having served it nothing past n.
func fs140ExpectWithholding(world *fs140World, name string) *Step {
	return fs140Do(name, func(ctx context.Context, net *Net) error {
		side := world.side(name)
		if err := side.AwaitAlarm(ctx, sidecar.SidecarHeadAlarmWithheld); err != nil {
			return err
		}
		if withheld := side.Stop.Withheld(); !proto.Equal(withheld, world.pins["p"]) {
			return fmt.Errorf("%s holds %v as the withheld tip, not p's A_%d", name, withheld, world.pins["p"].GetVersion())
		}
		if err := fs140ExpectSeal(world, sidecar.HeadStopWithheld, name); err != nil {
			return err
		}
		if pin := world.clients[name].Pin(); !proto.Equal(pin, world.witnessed) {
			return fmt.Errorf("%s's follower stands at %d, past what H served it", name, pin.GetVersion())
		}
		return nil
	})
}

// H withholds n+1 from d alone, serving it to p and h: d's exchange with p, a third device, finds p ahead and fetches
// through H, which serves nothing; past HeadCheckFetchTimeout d's proof request to p verifies, PROOF OF WITHHOLDING,
// and d alarms withheld and stops sealing at once, holding p's A_{n+1} as the withheld tip; p never counts as d's
// witness meanwhile, d sending proven.
func Fs140Withheld(net *Net) *Schedule {
	world := newFs140World()
	return fs140Schedule("FS-140 withheld", world,
		fs140Setup(world, []string{"h", "d", "p"}, false),
		fs140WitnessTheTip(world, "h", "d", "p"),
		fs140Sequence(world, "d"),
		fs140Do("d", func(ctx context.Context, net *Net) error {
			if err := fs140Exchange(ctx, world, "d", "p", false); err != nil {
				return err
			}
			return fs140ExpectSeal(world, "", "d")
		}),
		fs17FetchTimesOut("d"),
		fs140ExpectWithholding(world, "d"),
		fs140Do("d", func(ctx context.Context, net *Net) error {
			if err := fs140Exchange(ctx, world, "d", "p", false); err != nil {
				return err
			}
			fs140Detach(world)
			return fs140ExpectWitnessed(world, world.witnessed, world.witnessedAt, "d")
		}),
	)
}

// The first steps of FS-17's relay cases with H in api's place: h, d, p and w witness at n, H sequences n+1 and
// withholds it from d and w, serving p and h, the server drops w-p from here on, and d's exchange with p finds p
// ahead, counting it as no witness.
func fs140RelaySteps(world *fs140World) []*Step {
	return []*Step{
		fs140Setup(world, []string{"h", "d", "p", "w"}, false),
		fs140WitnessTheTip(world, "h", "d", "p", "w"),
		fs140Sequence(world, "d", "w"),
		fs140Do("d", func(ctx context.Context, net *Net) error {
			world.headCheck.Partition(world.side("w"), world.side("p"), true)
			return fs140Exchange(ctx, world, "d", "p", false)
		}),
	}
}

// FS-17's relayed proof with H in api's place: past HeadCheckFetchTimeout d's proof request to p verifies, so d stops
// at once and sends the withheld tip as proven. w, which reaches d alone and stands at d's pin, counts d as no witness,
// fetches through H, which serves it nothing past n, and past its own HeadCheckFetchTimeout verifies the proof d
// serves, which carries on past d's own pin, and stops at once too; neither's witnessed_at moves.
func Fs140RelayedProof(net *Net) *Schedule {
	world := newFs140World()
	steps := append(fs140RelaySteps(world),
		fs17FetchTimesOut("d"),
		fs140ExpectWithholding(world, "d"),
		fs140Do("w", func(ctx context.Context, net *Net) error {
			// d sends proven: no witness of w's
			if err := fs140Exchange(ctx, world, "w", "d", false); err != nil {
				return err
			}
			return fs140ExpectSeal(world, "", "w")
		}),
		fs17FetchTimesOut("w"),
		fs140ExpectWithholding(world, "w"),
		fs140Do("w", func(ctx context.Context, net *Net) error {
			fs140Detach(world)
			return fs140ExpectWitnessed(world, world.witnessed, world.witnessedAt, "d", "w")
		}),
	)
	return fs140Schedule("FS-140 relayed proof", world, steps...)
}

// FS-17's relay row with H in api's place: the server drops d-p too once d has learned p's pin, so past
// HeadCheckFetchTimeout d's proof request goes unanswered, and d holds p's A_{n+1} UNVERIFIED with p its claimant,
// alarms, and sends it as unverified. w, which reaches d alone, holds the relayed copy and alarms in turn. Neither
// counts the other, neither's witnessed_at moves, and neither stops sealing before witness_bound_hours from its last
// witness, which then stops both.
func Fs140RelayedUnverified(net *Net) *Schedule {
	world := newFs140World()
	bound := time.Duration(sidecar.WitnessBoundDefaultHours) * time.Hour
	steps := append(fs140RelaySteps(world),
		fs140Do("d", func(ctx context.Context, net *Net) error {
			// the server drops d-p from here on, the proof request among it
			world.headCheck.Partition(world.side("d"), world.side("p"), true)
			return nil
		}),
		fs17FetchTimesOut("d"),
		fs17CallTimesOut("d"),
		fs140Do("w", func(ctx context.Context, net *Net) error {
			if err := world.side("d").AwaitAlarm(ctx, sidecar.SidecarHeadAlarmUnverified); err != nil {
				return err
			}
			for _, pair := range [][2]string{{"w", "d"}, {"d", "w"}} {
				if err := fs140Exchange(ctx, world, pair[0], pair[1], false); err != nil {
					return err
				}
			}
			if err := world.side("w").AwaitAlarm(ctx, sidecar.SidecarHeadAlarmUnverified); err != nil {
				return err
			}
			fs140Detach(world)
			for _, name := range []string{"d", "w"} {
				side := world.side(name)
				held := side.Stop.Unverified()
				pin := &bridge.AuthPin{}
				if len(held) != 1 || proto.Unmarshal(held[0], pin) != nil || !proto.Equal(pin, world.pins["p"]) {
					return fmt.Errorf("%s holds %d UNVERIFIED pins, want p's A_%d alone", name, len(held), world.pins["p"].GetVersion())
				}
				if side.Stop.Withheld() != nil || 0 < len(side.Alarms(sidecar.SidecarHeadAlarmWithheld)) {
					return fmt.Errorf("%s holds proof of withholding it was never served", name)
				}
			}
			if err := fs140ExpectSeal(world, "", "d", "w"); err != nil {
				return err
			}
			if err := fs140ExpectWitnessed(world, world.witnessed, world.witnessedAt, "d", "w"); err != nil {
				return err
			}
			net.Clock().AdvanceTo(world.witnessedAt.Add(bound))
			return fs140ExpectSeal(world, sidecar.HeadStopUnwitnessed, "d", "w")
		}),
	)
	return fs140Schedule("FS-140 relayed unverified", world, steps...)
}

// A minute on, d and p exchange both ways and witness each other at d's pin, the time then kept at at.
func fs140WitnessAgain(world *fs140World, at *time.Time) *Step {
	step := fs140Do("d", func(ctx context.Context, net *Net) error {
		if err := fs140Exchanges(ctx, world, true, "d", "p"); err != nil {
			return err
		}
		if err := fs140Settle(ctx, world, "d", "p"); err != nil {
			return err
		}
		*at = net.Clock().Now()
		return fs140ExpectWitnessed(world, world.pins["d"], *at, "d", "p")
	})
	step.Advance = time.Minute
	return step
}

// H serves d a log that ends at n, below its pin, or the whole log again; d's running follower stands at n+1 either
// way, a log never shrinking.
func fs140ServeD(world *fs140World, whole bool) *Step {
	return fs140Do("holder", func(ctx context.Context, net *Net) error {
		if whole {
			world.views["d"].ServeAll()
		} else {
			world.views["d"].ServeThrough(world.witnessed.GetVersion())
		}
		return fs140CatchUp(ctx, world, func(string) *bridge.AuthPin { return world.pins["d"] }, "d")
	})
}

// d follows H, still serving a log that ends at n, as refused says of each follow: nothing is alarmed of a holder that
// may be behind for a moment, then a minute on one rollback head_alarm with d's pin and H's tip, and no second one while
// H stays there. d's follower restarted here, so what it saw before counts for nothing.
func fs140AlarmOfTheRollback(world *fs140World, refused error) []*Step {
	follow := func(want int) *Step {
		return fs140Do("d", func(ctx context.Context, net *Net) error {
			if err := world.clients["d"].CatchUp(ctx); !errors.Is(err, refused) {
				return fmt.Errorf("d's follow of a log ending at %d: %v, want %v", world.witnessed.GetVersion(), err, refused)
			}
			return world.expectRollbackAlarms("d", want)
		})
	}
	first, confirmed, later := follow(0), follow(1), follow(1)
	confirmed.Advance = sidecar.DefaultConfigClientSettings().RollbackConfirmInterval
	later.Advance = confirmed.Advance
	return []*Step{first, confirmed, later}
}

// H's log reaches d's pin again: the one alarm stays the only one.
func fs140NoMoreAlarms(world *fs140World) *Step {
	return fs140Do("d", func(ctx context.Context, net *Net) error {
		return world.expectRollbackAlarms("d", 1)
	})
}

// d and p witness at n+1, then H rolls d back, serving it a log that ends at n. d restarts from its authlog/, which
// holds the pin at n+1 and no rows to stand on, and its first follow refuses H's log as a rollback
// (ErrConfigBelowPin), standing at no state below its pin, so d and p count each other as no witness, and d raises one
// rollback head_alarm a minute on. H serves the whole log again: d stands at n+1, and d and p witness each other there.
func Fs140Rollback(net *Net) *Schedule {
	world := newFs140World()
	world.pinAlone["d"] = true
	var rolledBackAt time.Time
	var witnessedAt time.Time
	noWitness := fs140Do("d", func(ctx context.Context, net *Net) error {
		for _, pair := range [][2]string{{"d", "p"}, {"p", "d"}} {
			if counted, _ := world.side(pair[0]).HeadCheckWith(ctx, world.side(pair[1])); counted {
				return fmt.Errorf("%s counted %s as a witness", pair[0], pair[1])
			}
		}
		return fs140ExpectWitnessed(world, world.pins["d"], rolledBackAt, "d", "p")
	})
	noWitness.Advance = time.Minute
	steps := []*Step{
		fs140Setup(world, []string{"h", "d", "p"}, false),
		fs140WitnessTheTip(world, "h", "d", "p"),
		fs140Sequence(world),
		fs140WitnessAgain(world, &rolledBackAt),
		fs140ServeD(world, false),
		fs140Do("d", func(ctx context.Context, net *Net) error {
			world.clients["d"].Close()
			err := fs140Follow(ctx, world, "d")
			if !errors.Is(err, sidecar.ErrConfigBelowPin) {
				return fmt.Errorf("d's restart on a log ending at %d: %v, want a rollback refused", world.witnessed.GetVersion(), err)
			}
			if pin := world.clients["d"].Pin(); pin != nil {
				return fmt.Errorf("d's restart stands at %d, below its pin %d", pin.GetVersion(), world.pins["d"].GetVersion())
			}
			return nil
		}),
	}
	steps = append(steps, fs140AlarmOfTheRollback(world, sidecar.ErrConfigBelowPin)...)
	steps = append(steps, noWitness, fs140ServeD(world, true), fs140WitnessAgain(world, &witnessedAt), fs140NoMoreAlarms(world))
	schedule := fs140Schedule("FS-140 rollback", world, steps...)
	schedule.Refuses = "d's restart on a log H serves ending below d's pin, as a rollback (ErrConfigBelowPin)"
	return schedule
}

// Fs140Rollback with what a device's authlog/ holds by default: d restarts on the log and rows it kept and stands at
// its pin n+1 while H serves it a log that ends at n, of which it takes nothing, raising the same one alarm, so d and p
// go on witnessing each other at n+1, as they do once H serves the whole log again.
func Fs140RollbackKeptLog(net *Net) *Schedule {
	world := newFs140World()
	var witnessedAt time.Time
	steps := []*Step{
		fs140Setup(world, []string{"h", "d", "p"}, false),
		fs140WitnessTheTip(world, "h", "d", "p"),
		fs140Sequence(world),
		fs140WitnessAgain(world, &witnessedAt),
		fs140ServeD(world, false),
		fs140Do("d", func(ctx context.Context, net *Net) error {
			world.clients["d"].Close()
			if err := fs140Follow(ctx, world, "d"); err != nil {
				return fmt.Errorf("d's restart on the log it kept, H's ending at %d: %w", world.witnessed.GetVersion(), err)
			}
			if pin := world.clients["d"].Pin(); world.clients["d"].State() == nil || !proto.Equal(pin, world.pins["d"]) {
				return fmt.Errorf("d's restart stands at %d, not on the log it kept at %d", pin.GetVersion(), world.pins["d"].GetVersion())
			}
			return nil
		}),
	}
	steps = append(steps, fs140AlarmOfTheRollback(world, nil)...)
	steps = append(steps, fs140WitnessAgain(world, &witnessedAt), fs140ServeD(world, true), fs140WitnessAgain(world, &witnessedAt), fs140NoMoreAlarms(world))
	schedule := fs140Schedule("FS-140 rollback on a kept log", world, steps...)
	schedule.Refuses = "a log H serves ending below the pin of d, which restarted on the log it kept and moves to no state of H's"
	return schedule
}

// Island device x, its own holder, its log its own under the one network_id, and paired with the store: d's session
// with x shows capability bit 5, and x's state holds every store device as of another island. d, p and x hold one ref
// at one chain. A minute on, d and x exchange both ways, each counting none on either side, the responder's half
// joined before it is read: neither sends an auth pin, a veto, or a proven or unverified pin, so neither compares the
// other's log, which differs from its own at every position both keep, and neither raises an alarm, holds an
// UNVERIFIED pin, or stops sealing; then d and p, of one store, witness each other at its tip.
func Fs140Island(net *Net) *Schedule {
	world := newFs140World()
	meet := fs140Do("d", func(ctx context.Context, net *Net) error {
		for _, pair := range [][2]string{{"d", "x"}, {"x", "d"}} {
			before := map[string]time.Time{}
			for _, name := range pair {
				before[name] = world.side(name).Stop.WitnessedAt()
			}
			if err := fs140Exchange(ctx, world, pair[0], pair[1], false); err != nil {
				return err
			}
			if err := fs140Settle(ctx, world, pair[1]); err != nil {
				return err
			}
			for _, name := range pair {
				if after := world.side(name).Stop.WitnessedAt(); !after.Equal(before[name]) {
					return fmt.Errorf("%s's witnessed_at moved from %s to %s in %s's exchange with %s", name, before[name], after, pair[0], pair[1])
				}
			}
		}
		if err := fs140Exchanges(ctx, world, true, "d", "p"); err != nil {
			return err
		}
		fs140Detach(world)
		d, x := world.side("d"), world.side("x")
		version := min(d.AuthSource().Pin().GetVersion(), x.AuthSource().Pin().GetVersion())
		chainD, keptD := d.AuthSource().ChainAt(version)
		chainX, keptX := x.AuthSource().ChainAt(version)
		if !keptD || !keptX || bytes.Equal(chainD, chainX) {
			return fmt.Errorf("d's log and x's agree at %d, so the island compared nothing it could fork on", version)
		}
		for _, side := range []*sidecartest.HeadCheckSidecar{d, x} {
			if alarms := side.Alarms(""); len(alarms) != 0 {
				return fmt.Errorf("%s raised %d alarms across two stores", side.Name, len(alarms))
			}
			if unverified := side.Stop.Unverified(); len(unverified) != 0 || side.Stop.Withheld() != nil {
				return fmt.Errorf("%s holds %d UNVERIFIED pins and withheld tip %v across two stores", side.Name, len(unverified), side.Stop.Withheld())
			}
		}
		if !x.Stop.WitnessedAt().IsZero() {
			return fmt.Errorf("x, alone in its island, witnessed at %s", x.Stop.WitnessedAt())
		}
		if err := fs140ExpectSeal(world, "", "d", "p", "x"); err != nil {
			return err
		}
		return fs140ExpectWitnessed(world, world.witnessed, net.Clock().Now(), "d", "p")
	})
	meet.Advance = time.Minute
	return fs140Schedule("FS-140 island", world,
		fs140Setup(world, []string{"h", "d", "p"}, true),
		fs140Do("setup", func(ctx context.Context, net *Net) error {
			ref := &protocol.RefHead{RepoId: fs140RepoId.Bytes(), RefId: fs140RefId.Bytes(), Version: 7, Chain: fs17Digest("fs140 ref 7")}
			for _, name := range []string{"d", "p", "x"} {
				world.side(name).Device.Heads.SetRef(ref, fs140GroupId)
				world.side(name).Device.Heads.StoreRef(ref)
			}
			return nil
		}),
		fs140WitnessTheTip(world, "h", "d", "p"),
		meet,
	)
}
