//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-143 at T2 (§18, §5; owner decision 817; STORAGE-814 T74; D-TEST-21): the cloud setup wizard on the cloud world
// (sidecartest/cloud_world.go): the person's device, a real Sidecar in a real ur daemon of the admission network, its
// wizard over a FakeCloud of GCP's and one of AWS's, each VM a real Sidecar that enrolls with the invite in its
// metadata. One schedule, three stacks, FI-35 checked after every step (fi35_world.go) beside FI-2's cloud share:
//
//	plan     cloud.plan on the device's daemon names the cloud's list price for the shape and its disk, and the cloud
//	         has made nothing
//	kills    a GCP indexer's create, the device killed at each of §11.7's steps, cloud.create.invite to .admit and,
//	         after the person's approval, .designate: each rerun, on a device whose memory the kill dropped, resumes
//	         from the stack record, finds the stack by its label and makes no second VM or disk. The kill between the
//	         invite and the create loses the invite with the device's memory, and the rerun mints another, for the VM
//	         it then makes: two invites minted, and the record counts the VM's own alone, since one no VM ever held
//	         lets none lapse and takes no replacement (DESIGN-COMPUTE 11.7). The VM enrolls once, a second
//	         enrollment with its invite is refused, the person's approval admits it, and the rerun designates it, which
//	         the log holds as a network indexer
//	answers  an AWS indexer's create with the cloud's answers lost: a lost find is tried again, and a lost create
//	         leaves the stack made, which the rerun finds, minting no second invite; the plan's answer lost makes
//	         nothing; status, stop, resize and start from the device's daemon by the kept credential, each with its
//	         first answer lost, then again
//	lapse    a GCP indexer whose VM does not boot before its invite lapses on the fake clock, its wizard the actor
//	         lapse: the lapsed invite is refused, the wizard replaces it in the VM's metadata once, the VM enrolls with the replacement, and the
//	         person's cancel, cloud.delete, removes what the wizard made, its key and kept credential with it
//
// FI-2's cloud share (fsCloudAskedDeletes): no delete reaches a cloud but one the person asked for, so no unknown answer
// cleans anything up.
//
// What T2 leaves out here: the plan's egress estimate, which the engine's CloudPrice does not carry; a cloud enclave on
// each cloud (FS-145's evidence check, STORAGE-814 T71; with no enclave
// provider the wizard stops an enclave kind at CLOUD_EVIDENCE); Community's store indexer, seeded as FS-129 does; the
// stack's own network with no ingress rule and the VM's outbound-only reach, which FakeCloud does not model; the cloud
// stopping a VM for an unpaid bill or a quota; the console's answer lost while create waits for the boot line; and the
// apps' screens.
//
// T3 (STORAGE-814 T75, QD-1880) runs this builder in server's sidecart3 (TestFs143OnT3): the device and every VM are
// Sidecars of the Net's sidecar tier, enrolled through server's api and Online on server's exchange; the invite is
// minted on POST /network/auth-keys as the owner's admin command (QD-1539), and server refuses the lapsed invite on the
// Net's clock.

package fault

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs143 = Register("FS-143", "", []Tier{TierT2, TierT3}, Fs143Wizard)

// A cloud world in a schedule: the world, the stacks its steps named, and the deletes the person asked for.
type fsCloudWorld struct {
	world *sidecartest.CloudWorld
	// the world's tunables, nil for its defaults
	settings *sidecartest.CloudWorldSettings

	stateLock sync.Mutex
	stacks    map[string]sidecar.Id
	asked     map[sidecar.Id]bool
}

func newFsCloudWorld() *fsCloudWorld {
	return &fsCloudWorld{stacks: map[string]sidecar.Id{}, asked: map[sidecar.Id]bool{}}
}

// Every stack the steps named.
func (self *fsCloudWorld) names() map[string]sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return maps.Clone(self.stacks)
}

// The stack a step named name, and whether one did.
func (self *fsCloudWorld) lookup(name string) (sidecar.Id, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stackId, ok := self.stacks[name]
	return stackId, ok
}

// The stack a step named name, or an error.
func (self *fsCloudWorld) stack(name string) (sidecar.Id, error) {
	stackId, ok := self.lookup(name)
	if !ok {
		return sidecar.Id{}, fmt.Errorf("no stack is named %s", name)
	}
	return stackId, nil
}

// Names the one stack of cloud the records hold that no step named yet; a name already given stays.
func (self *fsCloudWorld) name(name string, cloud string) error {
	if _, ok := self.lookup(name); ok {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	named := map[sidecar.Id]bool{}
	for _, stackId := range self.stacks {
		named[stackId] = true
	}
	fresh := []sidecar.Id{}
	for _, stackId := range self.world.Stacks().StackIds() {
		record := self.world.Stacks().Record(stackId)
		if record != nil && record.Cloud == cloud && !named[stackId] {
			fresh = append(fresh, stackId)
		}
	}
	if len(fresh) != 1 {
		return fmt.Errorf("%d new stacks on %s, not one", len(fresh), cloud)
	}
	self.stacks[name] = fresh[0]
	return nil
}

// The person asks to delete the stack.
func (self *fsCloudWorld) ask(stackId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked[stackId] = true
}

func (self *fsCloudWorld) wasAsked(stackId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked[stackId]
}

// FI-2's cloud share: every delete a cloud took names a stack the person asked to delete.
func fsCloudAskedDeletes(world *fsCloudWorld) Invariant {
	return NewInvariant("FI-2/cloud-unknown", func(ctx context.Context, oracle *Oracle) error {
		if world.world == nil {
			return nil
		}
		for _, call := range world.world.Calls() {
			if (call.Op == "delete" || call.Op == "delete_vm" || call.Op == "delete_disk") && call.Outcome != sidecartest.CloudWorldRefused && !world.wasAsked(call.StackId) {
				return fmt.Errorf("%s deleted stack %s, which the person did not ask to delete", call.Cloud, call.StackId)
			}
		}
		return nil
	})
}

// A step by actor on the world, its failures the step's.
func fsCloudDo(actor string, world *fsCloudWorld, body func(ctx context.Context) error) *Step {
	return &Step{Actor: actor, Action: func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			return body(ctx)
		})
	}}
}

// The first step: the world on the Net's tier, then body.
func fsCloudSetup(world *fsCloudWorld, body func() error) *Step {
	return &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		return fsTeamCatch(func() error {
			world.world = sidecartest.NewCloudWorld(fsTeamFailer{}, net, world.settings)
			return body()
		})
	}}
}

// A schedule of steps on world, closed at its end, checked by FI-35 and FI-2's cloud share after every step. Its
// devices and VMs are connect clients on the Net's exchange, so it names T3 (Schedule.Tiers).
func fsCloudSchedule(id string, world *fsCloudWorld, steps ...*Step) *Schedule {
	closeWorld := &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		if world.world != nil {
			world.world.Close()
		}
		return nil
	}}
	return &Schedule{Id: id, Steps: append(steps, closeWorld), Check: []Invariant{FI(35), fsCloudAskedDeletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}

// The plain indexer's plan on cloud, its least shape, in a region the wizard offers it.
func fsCloudPlan(cloud string) sidecar.CloudPlanArgs {
	region := "us-central1"
	if cloud == sidecar.CloudAws {
		region = "us-east-2"
	}
	return sidecar.CloudPlanArgs{Cloud: cloud, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: region}
}

// One create on a wizard of its own, as ur daemon's cloud.create runs it: of the stack a step named name, or a new one
// of cloud's where none is.
func fsCloudCreate(ctx context.Context, world *fsCloudWorld, cloud string, name string) (*sidecar.CloudCreateResult, error) {
	wizard, err := world.world.Wizard()
	if err != nil {
		return nil, err
	}
	params := &sidecar.CloudCreateParams{Plan: fsCloudPlan(cloud)}
	if stackId, ok := world.lookup(name); ok {
		params.StackId = &stackId
	}
	return wizard.Create(ctx, params)
}

// The device's wizard, actor, creates name's stack on cloud until barrier, where it is killed; then the stack is named.
// Every site a schedule awaits is armed before its first step, an arm taking the first arrival of its actor, so a
// schedule that kills two stacks' creates at the same step runs each under an actor of its own.
func fsCloudKillAt(world *fsCloudWorld, actor string, cloud string, name string, barrier string) []*Step {
	return []*Step{
		{Actor: actor, Await: barrier, Action: func(ctx context.Context, net *Net) error {
			return fsTeamCatch(func() error {
				result, err := fsCloudCreate(ctx, world, cloud, name)
				return fmt.Errorf("create ended before %s: %+v, %v", barrier, result, err)
			})
		}},
		{Actor: actor, Kill: true},
		fsCloudDo("person", world, func(ctx context.Context) error {
			return world.name(name, cloud)
		}),
	}
}

// The device's create of name's stack, which must end waiting for pending ("" for done).
func fsCloudCreateTo(world *fsCloudWorld, cloud string, name string, pending string) *Step {
	return fsCloudDo("device", world, func(ctx context.Context) error {
		result, err := fsCloudCreate(ctx, world, cloud, name)
		if err != nil {
			return fmt.Errorf("create of %s: %w", name, err)
		}
		if result.Pending != pending {
			return fmt.Errorf("create of %s waits for %q, not %q", name, result.Pending, pending)
		}
		return world.name(name, cloud)
	})
}

// The cloud's stacks, and the one a step named name among them.
func fsCloudStackOf(world *fsCloudWorld, cloud string, name string) ([]*sidecartest.FakeCloudStack, *sidecartest.FakeCloudStack, error) {
	stackId, err := world.stack(name)
	if err != nil {
		return nil, nil, err
	}
	stacks := world.world.Cloud(cloud).Stacks()
	for _, stack := range stacks {
		if stack.Resources.StackId == stackId {
			return stacks, stack, nil
		}
	}
	return stacks, nil, nil
}

// The person approves name's VM, which the log then admits.
func fsCloudApprove(world *fsCloudWorld, name string) *Step {
	return fsCloudDo("person", world, func(ctx context.Context) error {
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		record := world.world.Stacks().Record(stackId)
		if record == nil || record.SidecarId == nil || record.ApprovalId == nil {
			return fmt.Errorf("%s's record names no VM or card: %+v", name, record)
		}
		if world.world.Admitted(*record.SidecarId) {
			return fmt.Errorf("%s's VM was admitted before the person approved it", name)
		}
		if err := world.world.Approve(*record.SidecarId); err != nil {
			return err
		}
		if !world.world.Admitted(*record.SidecarId) {
			return fmt.Errorf("%s's VM is not admitted after the approval", name)
		}
		return nil
	})
}

// The log holds name's VM as a network indexer.
func fsCloudDesignated(world *fsCloudWorld, name string) error {
	stackId, err := world.stack(name)
	if err != nil {
		return err
	}
	record := world.world.Stacks().Record(stackId)
	if record == nil || record.SidecarId == nil || record.Step != sidecar.CloudStepDesignate {
		return fmt.Errorf("%s's record is not done: %+v", name, record)
	}
	world.world.Settle()
	if !slices.ContainsFunc(world.world.Admission().State().Indexers(), func(indexer sidecar.ConfigIndexer) bool {
		return indexer.SidecarId == *record.SidecarId && indexer.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK
	}) {
		return fmt.Errorf("the log holds no network designation of %s's VM", name)
	}
	return nil
}

// See the file header.
func Fs143Wizard(net *Net) *Schedule {
	world := newFsCloudWorld()
	steps := []*Step{
		fsCloudSetup(world, func() error {
			return world.world.SignIn(sidecar.CloudGcp, sidecar.Id{})
		}),
		// plan: the price before anything is made
		fsCloudDo("device", world, func(ctx context.Context) error {
			plan := &sidecar.CloudPlan{}
			if err := world.world.Call(sidecar.DaemonMethodCloudPlan, &sidecar.DaemonCloudPlanParams{CloudPlanArgs: fsCloudPlan(sidecar.CloudGcp)}, plan); err != nil {
				return fmt.Errorf("cloud.plan: %w", err)
			}
			if plan.Price == nil || plan.Price.VmNanoUsdPerHour <= 0 || plan.Price.DiskNanoUsdPerHour <= 0 || plan.MachineType == "" {
				return fmt.Errorf("the plan names no price: %+v", plan)
			}
			for _, cloud := range world.world.Clouds() {
				if stacks := world.world.Cloud(cloud).Stacks(); len(stacks) != 0 {
					return fmt.Errorf("the plan made %d stacks on %s", len(stacks), cloud)
				}
			}
			return nil
		}),
	}

	// kills: GCP's stack a, the device killed at each step
	for _, barrier := range []string{"cloud.create.invite", "cloud.create.create", "cloud.create.boot", "cloud.create.enroll", "cloud.create.evidence", "cloud.create.admit"} {
		steps = append(steps, fsCloudKillAt(world, "device", sidecar.CloudGcp, "a", barrier)...)
	}
	steps = append(steps,
		fsCloudCreateTo(world, sidecar.CloudGcp, "a", "admission"),
		fsCloudDo("vm", world, func(ctx context.Context) error {
			stacks, stack, err := fsCloudStackOf(world, sidecar.CloudGcp, "a")
			if err != nil {
				return err
			}
			if len(stacks) != 1 || stack == nil || stack.InviteCount != 1 {
				return fmt.Errorf("GCP holds %d stacks after the kills, a's metadata took %+v", len(stacks), stack)
			}
			record := world.world.Stacks().Record(stack.Resources.StackId)
			if record.InviteCount != 1 {
				return fmt.Errorf("a's record counts %d invites for its VM, not the one the VM was made with", record.InviteCount)
			}
			if minted := len(world.world.Invites()); minted != 2 {
				return fmt.Errorf("the device minted %d invites, not the one the kill lost and the VM's own", minted)
			}
			if took := world.world.Adapter(sidecar.CloudGcp).Took("create"); took != 1 {
				return fmt.Errorf("GCP took %d creates", took)
			}
			// a second enrollment with the invite the VM used is refused
			invite, _ := world.world.Cloud(sidecar.CloudGcp).Invite(stack.Resources.StackId)
			if _, err := world.world.Enroll(sidecar.CloudGcp, stack.Resources.StackId, invite); err == nil {
				return errors.New("a second sidecar enrolled with a's invite")
			}
			return nil
		}),
		fsCloudApprove(world, "a"),
	)
	steps = append(steps, fsCloudKillAt(world, "device", sidecar.CloudGcp, "a", "cloud.create.designate")...)
	steps = append(steps,
		fsCloudCreateTo(world, sidecar.CloudGcp, "a", ""),
		fsCloudDo("person", world, func(ctx context.Context) error {
			return fsCloudDesignated(world, "a")
		}),
	)

	// answers: AWS's stack b, each of the cloud's answers lost once
	steps = append(steps,
		fsCloudDo("person", world, func(ctx context.Context) error {
			return world.world.SignIn(sidecar.CloudAws, sidecar.Id{})
		}),
		fsCloudDo("device", world, func(ctx context.Context) error {
			adapter := world.world.Adapter(sidecar.CloudAws)
			adapter.LoseAnswer("find", 1)
			adapter.LoseAnswer("create", 1)
			if _, err := fsCloudCreate(ctx, world, sidecar.CloudAws, "b"); !errors.Is(err, sidecartest.ErrCloudWorldAnswerLost) {
				return fmt.Errorf("a create whose answer was lost: %v", err)
			}
			if err := world.name("b", sidecar.CloudAws); err != nil {
				return err
			}
			if took := adapter.Took("find"); took != 2 {
				return fmt.Errorf("a lost find was tried %d times", took)
			}
			stacks, stack, err := fsCloudStackOf(world, sidecar.CloudAws, "b")
			if err != nil || len(stacks) != 1 || stack == nil {
				return fmt.Errorf("AWS holds %d stacks after the lost create: %v", len(stacks), err)
			}
			return nil
		}),
		fsCloudCreateTo(world, sidecar.CloudAws, "b", "admission"),
		fsCloudDo("vm", world, func(ctx context.Context) error {
			stackId, err := world.stack("b")
			if err != nil {
				return err
			}
			if record := world.world.Stacks().Record(stackId); record.InviteCount != 1 {
				return fmt.Errorf("b's rerun minted a second invite: %d", record.InviteCount)
			}
			if took := world.world.Adapter(sidecar.CloudAws).Took("create"); took != 1 {
				return fmt.Errorf("AWS took %d creates", took)
			}
			return nil
		}),
		fsCloudApprove(world, "b"),
		fsCloudCreateTo(world, sidecar.CloudAws, "b", ""),
		fsCloudDo("device", world, func(ctx context.Context) error {
			if err := fsCloudDesignated(world, "b"); err != nil {
				return err
			}
			adapter := world.world.Adapter(sidecar.CloudAws)
			// the plan's answer lost: nothing is made
			before := len(world.world.Stacks().StackIds())
			adapter.LoseAnswer("plan", 1)
			if _, err := fsCloudCreate(ctx, world, sidecar.CloudAws, ""); !errors.Is(err, sidecartest.ErrCloudWorldAnswerLost) {
				return fmt.Errorf("a create whose plan's answer was lost: %v", err)
			}
			if after := len(world.world.Stacks().StackIds()); after != before || len(world.world.Cloud(sidecar.CloudAws).Stacks()) != 1 {
				return fmt.Errorf("a lost plan made a stack: %d records from %d", after, before)
			}
			// the acts from the app by the kept credential, each answer lost once
			stackId, err := world.stack("b")
			if err != nil {
				return err
			}
			stack := &sidecar.DaemonCloudStackParams{StackId: stackId}
			for _, act := range []struct {
				op     string
				method string
				params any
			}{
				{op: "status", method: sidecar.DaemonMethodCloudStatus, params: stack},
				{op: "stop", method: sidecar.DaemonMethodCloudStop, params: stack},
				{op: "resize", method: sidecar.DaemonMethodCloudResize, params: &sidecar.DaemonCloudResizeParams{StackId: stackId, Shape: "cpu-4", DataDiskGiB: 20}},
				{op: "start", method: sidecar.DaemonMethodCloudStart, params: stack},
			} {
				adapter.LoseAnswer(act.op, 1)
				if err := world.world.Call(act.method, act.params, nil); err == nil {
					return fmt.Errorf("%s answered with its answer lost", act.method)
				}
				if err := world.world.Call(act.method, act.params, nil); err != nil {
					return fmt.Errorf("%s again: %w", act.method, err)
				}
			}
			_, held, err := fsCloudStackOf(world, sidecar.CloudAws, "b")
			if err != nil || held == nil || held.State != sidecartest.FakeCloudRunning || held.DataDiskGiB != 20 {
				return fmt.Errorf("b after the acts: %+v, %v", held, err)
			}
			if record := world.world.Stacks().Record(stackId); record.Shape != "cpu-4" || record.DataDiskGiB != 20 {
				return fmt.Errorf("b's record after the resize: %s, %d GiB", record.Shape, record.DataDiskGiB)
			}
			return nil
		}),
	)

	// lapse: GCP's stack c, its VM late past its invite's minutes, then canceled
	lifetime := sidecar.DefaultCloudSettings().InviteLifetime
	poll := sidecar.DefaultCloudSettings().ConsolePollInterval
	steps = append(steps,
		fsCloudDo("person", world, func(ctx context.Context) error {
			world.world.SetAutoBoot(false)
			return world.world.SignIn(sidecar.CloudGcp, sidecar.Id{})
		}),
	)
	steps = append(steps, fsCloudKillAt(world, "lapse", sidecar.CloudGcp, "c", "cloud.create.boot")...)
	steps = append(steps,
		&Step{Actor: "vm", Advance: lifetime + time.Minute, Action: func(ctx context.Context, net *Net) error {
			return fsTeamCatch(func() error {
				stackId, err := world.stack("c")
				if err != nil {
					return err
				}
				// the VM boots past its invite's minutes, and the api refuses the invite
				if _, err := world.world.BootVm(sidecar.CloudGcp, stackId); err == nil {
					return errors.New("a VM enrolled with an invite past its minutes")
				}
				return nil
			})
		}},
		// the wizard finds the invite lapsed and replaces it, then waits on the console
		&Step{Actor: "lapse", Background: true, Action: func(ctx context.Context, net *Net) error {
			return fsTeamCatch(func() error {
				result, err := fsCloudCreate(ctx, world, sidecar.CloudGcp, "c")
				if err != nil {
					return fmt.Errorf("c's create after the lapse: %w", err)
				}
				if result.Pending != "admission" || result.Record.InviteCount != 2 {
					return fmt.Errorf("c's create after the lapse: %+v, %+v", result, result.Record)
				}
				return nil
			})
		}},
		fsCloudDo("vm", world, func(ctx context.Context) error {
			stackId, err := world.stack("c")
			if err != nil {
				return err
			}
			if err := world.world.Adapter(sidecar.CloudGcp).AwaitInvite(ctx, stackId, 2); err != nil {
				return err
			}
			_, err = world.world.BootVm(sidecar.CloudGcp, stackId)
			return err
		}),
		&Step{Actor: "lapse", Advance: poll, Join: true},
		// the person's cancel removes what the wizard made
		fsCloudDo("person", world, func(ctx context.Context) error {
			stackId, err := world.stack("c")
			if err != nil {
				return err
			}
			world.ask(stackId)
			if err := world.world.Call(sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId}, nil); err != nil {
				return fmt.Errorf("cloud.delete of c: %w", err)
			}
			_, held, err := fsCloudStackOf(world, sidecar.CloudGcp, "c")
			if err != nil || held == nil || held.State != sidecartest.FakeCloudGone {
				return fmt.Errorf("c after the cancel: %+v, %v", held, err)
			}
			if record := world.world.Stacks().Record(stackId); record != nil {
				return errors.New("c's record outlived the cancel")
			}
			key := hex.EncodeToString(stackId[:])
			for _, name := range world.world.KeychainNames() {
				if strings.Contains(name, key) {
					return fmt.Errorf("the keychain keeps %s after the cancel", name)
				}
			}
			return nil
		}),
	)
	return fsCloudSchedule("FS-143", world, steps...)
}
