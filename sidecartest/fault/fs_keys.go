// FS-15, FS-18, FS-20, FS-22, FS-23, FS-24, FS-104 and FS-105 (§22.8; §10; KEYS-M2-27, KEYS-M2-28, KEYS-M2-29,
// KEYS-M7-01): gkm's schedules from sidecartest/gkmschedule, each run on the Net under every rule §22.8 gives its row.
// The world is gkm's group client, every device its own engine, keychain and store, against gkmservice's engine on the
// Net's stores, so every one of gkm's store requests passes the Net's fault queue and blob recorder and every barrier
// the client and the engine name reaches the Net's driver (gkmschedule's net.go). A world's failure inside a step, a
// Fatal, ends the step with its error, and an Errorf fails the step at its end.
//
// FS-15, FS-20, FS-24 and FS-104 run on v0's deliveries (QD-1086; owner decisions 610 and 627): their worlds have the
// MLS wire off (gkmschedule.FsKeysV0), so every group key goes by KeyDelivery wraps, as §22.8's four rows say since
// KEYS's rework; the other rows' drafted schedules still run on the MLS subset, dark for Later, and count only what
// v0's wraps keep (DESIGN-DEFER.md's keys-mls).
//
// The rows' checks are FI-3 and FI-4, which are TEST-M2-05's oracles and not bound yet, so a schedule here names
// FsKeysOneLadder, one ladder in each group, in FI-4's place, as fs_team.go names its agreement check; once FI-4
// binds, each schedule adds FI(4) beside it. FI-12 (FS-20), FI-28 (FS-104) and FI-29 (FS-105) are TEST-M3-01's and
// KEYS-M2-28's and KEYS-M2-29's: FS-104's oracle is sidecartest.DeliveryOracle, which the schedule consults itself,
// and FS-105's the copy's reach, which the schedule computes itself.
//
// Registered, each on T2 (a T2+T3 row's T3 runs gkmschedule's builders on server's stores in server/gkm, outside this
// registry, until T3's Nets take the store clock the ReaderKey and retention rules read from LastModified):
//
//   - FS-15: a member device's and an agent's wrapped rotations race for generation 2 as two actors, so the
//     explorer's seeds choose who runs at each of the client's and the engine's barriers, and the row's unknown rule
//     loses each write's answer in turn: one gen/2 in every order, both rotators and the other member device
//     converging on it. The removal with every member device offline, the kills around a REMOVE rotation's wrap and
//     gen/ writes and the stale tip are clauses; the lost and killed claims are gkmschedule's T2 test alone
//     (rows_v0_test.go), since a rerun losing one write's answer under the unknown rule does not reach the write the
//     dry run counted there.
//   - FS-18: a covered agent's Suspend and what its keys reach after it.
//   - FS-20: a rotation claimed and its rotator gone, then every member device lost: code-only recovery from the
//     member's RecoveryWraps and the ladder, and the REMOVE rotation past the lost devices the first new generation;
//     KF1's creator killed at each step, a clause.
//   - FS-22: a compromise rebind closing the gate at the old generation, beside a routine one's.
//   - FS-23: a depositor refusing an older drop key after a removal, beside the depositor's honest follow; and its
//     mailbox case, M7's: a tag:mail receiver refusing a drop key that does not cover a removal and one that lapsed
//     while the readers were offline, beside its following a rotation and a writer back renewing the key in time.
//   - FS-24: an idle writer told pending and wrap-pending at an unchanged generation, after a Redis loss too, its late
//     delivery done at once; a rotation raising gkm:<group_id> at its generation, a clause.
//   - FS-104: delivery authority, forged: deliveries a colluding gkm serves past every check, each judged invalid
//     alike by members and the oracle and poisoning g, the rotation past it a wrapped REMOVE rotation, beside its
//     twin, honest late deliveries judged valid with nothing rotating; a delivery by a clock 50 s behind the claim's,
//     a clause.
//   - FS-105: an advertisement valid past 7 days refused, beside the copied keychain's 60 days.
//
// Each row's other schedules run as clauses under the same rules (fs_keys_test.go).

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/gkmschedule"
)

var (
	Fs15        = Register("FS-15", "", []Tier{TierT2}, Fs15RotationRace)
	Fs18        = Register("FS-18", "", []Tier{TierT2}, Fs18CoveredAgentSuspended)
	Fs20        = Register("FS-20", "", []Tier{TierT2}, Fs20CodeOnlyRecovery)
	Fs22        = Register("FS-22", "", []Tier{TierT2}, Twin(Fs22CompromiseRebind, Fs22RoutineRebind))
	Fs23        = Register("FS-23", "", []Tier{TierT2}, Twin(Fs23DepositorReplay, Fs23Depositor))
	Fs23Mailbox = Register("FS-23", "mailbox", []Tier{TierT2}, Twin(Fs23MailboxRefusals, Fs23MailboxFollows))
	Fs24        = Register("FS-24", "", []Tier{TierT2}, Fs24IdleWriterHint)
	Fs104       = Register("FS-104", "", []Tier{TierT2}, Twin(Fs104DeliveryAuthority, Fs104HonestLateDeliveries))
	Fs105       = Register("FS-105", "", []Tier{TierT2}, Twin(Fs105LongAdvertisement, Fs105CopiedAgentKeychain))

	Fs15RemovalOfflineClause     = RegisterClause("FS-15", "", "removal offline", Fs15RemovalOffline)
	Fs15KillsBetweenWritesClause = RegisterClause("FS-15", "", "kills between writes", Fs15KillsBetweenWrites)
	Fs15StaleTipClause           = RegisterClause("FS-15", "", "stale tip", Fs15StaleTip)
	Fs20Kf1KillsClause           = RegisterClause("FS-20", "", "kf1 kills", Fs20Kf1Kills)
	Fs24RotationGroupHintClause  = RegisterClause("FS-24", "", "rotation group hint", Fs24RotationGroupHint)
	Fs104TrailingClockClause     = RegisterClause("FS-104", "", "trailing clock", Fs104TrailingClock)
)

// A failure the gkm world raised inside a step.
type fsKeysFailure struct {
	err error
}

// The gkm world's FsKeysT inside a schedule: Fatal panics, and fsKeysCatch recovers it into the step's error;
// Errorf gathers what the step returns at its end; each cleanup runs at the schedule's last step.
type fsKeysFailer struct {
	ctx context.Context

	stateLock sync.Mutex
	errs      []error
	cleanups  []func()
}

var _ gkmschedule.FsKeysT = (*fsKeysFailer)(nil)

func (self *fsKeysFailer) Helper() {}

func (self *fsKeysFailer) Fatal(args ...any) {
	panic(fsKeysFailure{err: errors.New(fmt.Sprint(args...))})
}

func (self *fsKeysFailer) Fatalf(format string, args ...any) {
	panic(fsKeysFailure{err: fmt.Errorf(format, args...)})
}

func (self *fsKeysFailer) Errorf(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.errs = append(self.errs, fmt.Errorf(format, args...))
}

func (self *fsKeysFailer) Context() context.Context {
	return self.ctx
}

func (self *fsKeysFailer) Cleanup(cleanup func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.cleanups = append(self.cleanups, cleanup)
}

// The errors gathered since the last call.
func (self *fsKeysFailer) takeErrs() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := errors.Join(self.errs...)
	self.errs = nil
	return err
}

// Runs body, turning a failure the world raises into its error.
func fsKeysCatch(body func()) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			failure, ok := recovered.(fsKeysFailure)
			if !ok {
				panic(recovered)
			}
			err = failure.err
		}
	}()
	body()
	return nil
}

// What one schedule builds and its steps share.
type fsKeysRun struct {
	net    *Net
	failer *fsKeysFailer
	// called as the last step begins waiting for the worlds' queued hints: nil in a schedule, a test's way to release a
	// hint send it holds only once that wait has begun
	awaitingHints func()

	stateLock sync.Mutex
	worlds    []*gkmschedule.FsKeysWorld
}

func newFsKeysRun(net *Net) *fsKeysRun {
	return &fsKeysRun{net: net, failer: &fsKeysFailer{ctx: net.Context()}}
}

// A world of one repo of kind on the run's Net, which the run's invariant checks after every step.
func (self *fsKeysRun) world(kind protocol.RepoKind) *gkmschedule.FsKeysWorld {
	world := gkmschedule.NewFsKeysWorldOnNet(self.failer, kind, self.net)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.worlds = append(self.worlds, world)
	return world
}

// world with the MLS wire off, as v0 runs (owner decision 610; gkmschedule.FsKeysV0): every device added after keys
// the repo by deliveries alone.
func (self *fsKeysRun) worldV0(kind protocol.RepoKind) *gkmschedule.FsKeysWorld {
	return gkmschedule.FsKeysV0(self.world)(kind)
}

// A step by actor running body, the failures the world raised there its error.
func (self *fsKeysRun) step(actor string, body func(ctx context.Context)) *Step {
	return &Step{Actor: actor, Action: func(ctx context.Context, net *Net) error {
		if err := fsKeysCatch(func() { body(ctx) }); err != nil {
			return err
		}
		return self.failer.takeErrs()
	}}
}

// step, queued: it starts with the next step's actors, which is what the explorer interleaves.
func (self *fsKeysRun) background(actor string, body func(ctx context.Context)) *Step {
	step := self.step(actor, body)
	step.Background = true
	return step
}

// The last step: every hint the worlds' engines queued is sent first, so a run makes the same Push writes whenever
// gkm's free senders get to them (§22.8's unknown rule loses each by its place among the host's writes, QD-1155), and
// then everything the worlds started closes, the last started first.
func (self *fsKeysRun) cleanup() *Step {
	return &Step{Actor: "cleanup", Action: func(ctx context.Context, net *Net) error {
		self.stateLock.Lock()
		worlds := append([]*gkmschedule.FsKeysWorld(nil), self.worlds...)
		self.stateLock.Unlock()
		if self.awaitingHints != nil {
			self.awaitingHints()
		}
		for _, world := range worlds {
			var err error
			net.Barriers().Blocking(func() { err = world.Engine.AwaitHints(ctx) })
			if err != nil {
				return err
			}
		}
		self.failer.stateLock.Lock()
		cleanups := self.failer.cleanups
		self.failer.cleanups = nil
		self.failer.stateLock.Unlock()
		for i := len(cleanups) - 1; 0 <= i; i -= 1 {
			cleanups[i]()
		}
		return nil
	}}
}

// The invariants every gkm schedule checks after every step: FsKeysOneLadder in FI-4's place.
func (self *fsKeysRun) checks() []Invariant {
	return []Invariant{NewInvariant("FsKeysOneLadder", func(ctx context.Context, oracle *Oracle) error {
		self.stateLock.Lock()
		worlds := append([]*gkmschedule.FsKeysWorld(nil), self.worlds...)
		self.stateLock.Unlock()
		for _, world := range worlds {
			if err := world.CheckLadders(ctx); err != nil {
				return err
			}
		}
		return nil
	})}
}

// gkmschedule's schedules, each whole and in order as one step of actor's, each on worlds of its own on the run's Net:
// a refusal names what it expects refused.
func fsKeysWhole(id string, refuses string, actor string, schedules ...func(t gkmschedule.FsKeysT, newWorld gkmschedule.FsKeysNewWorld)) Builder {
	return fsKeysWholeOn(false, id, refuses, actor, schedules...)
}

// fsKeysWhole on worlds with the MLS wire off, as v0 runs.
func fsKeysWholeV0(id string, refuses string, actor string, schedules ...func(t gkmschedule.FsKeysT, newWorld gkmschedule.FsKeysNewWorld)) Builder {
	return fsKeysWholeOn(true, id, refuses, actor, schedules...)
}

// fsKeysWhole's schedules on v0's worlds where v0 is set, on the drafted MLS wire's otherwise.
func fsKeysWholeOn(v0 bool, id string, refuses string, actor string, schedules ...func(t gkmschedule.FsKeysT, newWorld gkmschedule.FsKeysNewWorld)) Builder {
	return func(net *Net) *Schedule {
		run := newFsKeysRun(net)
		newWorld := run.world
		if v0 {
			newWorld = run.worldV0
		}
		steps := []*Step{}
		for _, schedule := range schedules {
			steps = append(steps, run.step(actor, func(ctx context.Context) {
				schedule(run.failer, newWorld)
			}))
		}
		steps = append(steps, run.cleanup())
		return &Schedule{Id: id, Steps: steps, Check: run.checks(), Tiers: []Tier{TierT2}, Refuses: refuses}
	}
}

// FS-15 on v0's deliveries: the member device a's rotation and the agent d's race for generation 2, each its own actor
// and each a wrapped rotation: one gen/2, both rotators holding it and b converging on it by its ReaderWrap, in every
// order the explorer chooses and with any one write's answer lost.
func Fs15RotationRace(net *Net) *Schedule {
	run := newFsKeysRun(net)
	var world *gkmschedule.FsKeysWorld
	var a, b, d *gkmschedule.FsKeysDevice
	var memberKey, agentKey *sidecar.EvsRepoKey
	steps := []*Step{
		run.step("setup", func(ctx context.Context) {
			world = run.worldV0(protocol.RepoKind_REPO_KIND_GENERAL)
			a = world.AddMember("a", false)
			b = world.AddMember("b", false)
			d = world.AddAgent("d")
			world.Grant(true, a, b, d)
			world.Admin(a)
			world.Advance()
			world.Publish()
			world.Create(a)
			world.Again("the agent's first wrap", func() error {
				_, err := d.Client.CurrentRepoKey(ctx, world.RepoId)
				return err
			})
		}),
		run.background("member", func(ctx context.Context) {
			world.Again("the member device's rotation", func() (err error) {
				memberKey, err = a.Client.RotateRepo(ctx, world.RepoId)
				return err
			})
		}),
		run.background("agent", func(ctx context.Context) {
			world.Again("the agent's rotation", func() (err error) {
				agentKey, err = d.Client.RotateRepo(ctx, world.RepoId)
				return err
			})
		}),
		{Actor: "member", Join: true},
		{Actor: "agent", Join: true},
		run.step("check", func(ctx context.Context) {
			if count := world.GenerationCount(); count != 2 {
				world.Fail("the race left %d generations", count)
			}
			generation2 := world.Generation(2)
			commitment := generation2.Rotate.GetCommitment()
			if !bytes.Equal(memberKey.Commitment(), commitment) || !bytes.Equal(agentKey.Commitment(), commitment) {
				world.Fail("the rotators hold generations %d and %d, not gen/2's", memberKey.Generation(), agentKey.Generation())
			}
			if generation2.Rotate.GetLeafWrap() != nil {
				world.Fail("a v0 rotation wrote a leaf_wrap")
			}
			world.Again("b's sync", func() error { return b.Client.SyncRepo(ctx, world.RepoId) })
			held, err := b.Client.CurrentRepoKey(ctx, world.RepoId)
			if err != nil || !bytes.Equal(held.Commitment(), commitment) {
				world.Fail("b does not converge on gen/2: %v", err)
			}
		}),
		run.cleanup(),
	}
	return &Schedule{Id: "FS-15 rotation race", Steps: steps, Check: run.checks(), Tiers: []Tier{TierT2}}
}

// FS-15's removal on v0: see gkmschedule's FsKeysScheduleV0RemovalWithEveryDeviceOffline.
var Fs15RemovalOffline = fsKeysWholeV0("FS-15 removal offline", "", "keys", gkmschedule.FsKeysScheduleV0RemovalWithEveryDeviceOffline)

// FS-15's kills around a REMOVE rotation's writes on v0: see gkmschedule's FsKeysScheduleV0KillsBetweenWrites.
var Fs15KillsBetweenWrites = fsKeysWholeV0("FS-15 kills between writes", "", "keys", gkmschedule.FsKeysScheduleV0KillsBetweenWrites)

// FS-15's stale tip on v0: see gkmschedule's FsKeysScheduleV0StaleTipClaimRefused.
var Fs15StaleTip = fsKeysWholeV0("FS-15 stale tip", "", "keys", gkmschedule.FsKeysScheduleV0StaleTipClaimRefused)

// FS-18: see gkmschedule's FsKeysScheduleCoveredAgentSuspended.
var Fs18CoveredAgentSuspended = fsKeysWhole("FS-18 covered agent suspended", "", "keys", gkmschedule.FsKeysScheduleCoveredAgentSuspended)

// FS-20 on v0: see gkmschedule's FsKeysScheduleV0CodeOnlyRecovery.
var Fs20CodeOnlyRecovery = fsKeysWholeV0("FS-20 code-only recovery", "", "keys", gkmschedule.FsKeysScheduleV0CodeOnlyRecovery)

// FS-20's KF1 legs on v0: see gkmschedule's FsKeysScheduleV0Kf1Kills.
var Fs20Kf1Kills = fsKeysWholeV0("FS-20 kf1 kills", "", "keys", gkmschedule.FsKeysScheduleV0Kf1Kills)

// FS-22: the gate closed at the old generation by a compromise rebind (FsKeysScheduleCompromiseRebind).
var Fs22CompromiseRebind = fsKeysWhole("FS-22 compromise rebind", "a write at the old generation, the gate closed", "keys", gkmschedule.FsKeysScheduleCompromiseRebind)

// FS-22's twin: a routine rebind, the gate open (FsKeysScheduleRoutineRebind).
var Fs22RoutineRebind = fsKeysWhole("FS-22 routine rebind", "", "keys", gkmschedule.FsKeysScheduleRoutineRebind)

// FS-23: an older drop key refused after a removal (FsKeysScheduleDepositorReplay).
var Fs23DepositorReplay = fsKeysWhole("FS-23 depositor replay", "an older unexpired GenRotate after a removal", "keys", gkmschedule.FsKeysScheduleDepositorReplay)

// FS-23's twin: the depositor follows the drop key (FsKeysScheduleDepositor).
var Fs23Depositor = fsKeysWhole("FS-23 depositor", "", "keys", gkmschedule.FsKeysScheduleDepositor)

// FS-23's mailbox case (KEYS-M7-01): the receiver refuses a drop key that does not cover a removal, and one that lapsed
// while every reader was offline past its life (FsKeysScheduleMailboxReceiverAfterARemoval,
// FsKeysScheduleMailboxReadersOffline).
var Fs23MailboxRefusals = fsKeysWhole("FS-23 mailbox refusals", "an uncovered drop key after a removal, and a lapsed one", "keys",
	gkmschedule.FsKeysScheduleMailboxReceiverAfterARemoval, gkmschedule.FsKeysScheduleMailboxReadersOffline)

// FS-23 mailbox's twin: the receiver follows a writer's rotation, and a writer back renews the drop key before it
// lapses (FsKeysScheduleMailboxReceiver, FsKeysScheduleMailboxRenewal).
var Fs23MailboxFollows = fsKeysWhole("FS-23 mailbox follows", "", "keys",
	gkmschedule.FsKeysScheduleMailboxReceiver, gkmschedule.FsKeysScheduleMailboxRenewal)

// FS-24 on v0: see gkmschedule's FsKeysScheduleV0IdleWriterHint.
var Fs24IdleWriterHint = fsKeysWholeV0("FS-24 idle writer hint", "", "keys", gkmschedule.FsKeysScheduleV0IdleWriterHint)

// FS-24's group topic on v0: see gkmschedule's FsKeysScheduleV0RotationGroupHint.
var Fs24RotationGroupHint = fsKeysWholeV0("FS-24 rotation group hint", "", "keys", gkmschedule.FsKeysScheduleV0RotationGroupHint)

// FS-104 on v0, forged: deliveries a colluding gkm serves past every check (FsKeysScheduleV0DeliveryAuthority).
var Fs104DeliveryAuthority = fsKeysWholeV0("FS-104 delivery authority", "deliveries signed at the wrong pin, by the wrong signer or to a non-holder, a colluding gkm serving them", "keys", gkmschedule.FsKeysScheduleV0DeliveryAuthority)

// FS-104's clock case on v0: see gkmschedule's FsKeysScheduleDeliveryByATrailingClock, whose pending run takes no
// Welcome on a world with the MLS wire off.
var Fs104TrailingClock = fsKeysWholeV0("FS-104 trailing clock", "", "keys", gkmschedule.FsKeysScheduleDeliveryByATrailingClock)

// FS-104's twin: honest late deliveries, valid for every verifier, nothing rotating (FsKeysScheduleV0HonestLateDeliveries).
var Fs104HonestLateDeliveries = fsKeysWholeV0("FS-104 honest late deliveries", "", "keys", gkmschedule.FsKeysScheduleV0HonestLateDeliveries)

// FS-105: an advertisement valid past 7 days refused (FsKeysScheduleLongAdvertisement).
var Fs105LongAdvertisement = fsKeysWhole("FS-105 long advertisement", "an advertisement valid past 7 days", "keys", gkmschedule.FsKeysScheduleLongAdvertisement)

// FS-105's twin: the copied keychain's 60 days (FsKeysScheduleCopiedAgentKeychain).
var Fs105CopiedAgentKeychain = fsKeysWhole("FS-105 copied agent keychain", "", "keys", gkmschedule.FsKeysScheduleCopiedAgentKeychain)
