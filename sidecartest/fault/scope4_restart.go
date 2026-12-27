//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// INTEGRATION.md SCOPE-4, step 1's restart (DESIGN-COMPUTE §11.7's fresh boot, §11.11's own-cloud row; QD-1542, QD-1688,
// QD-1840), on FS-145's world under the policy scope4.go installs: a person restarts her enclaves on Google Cloud's TDX
// and on AWS's SEV-SNP. Each is the next incarnation on the same VM and disk, with a B, a nonce and an invite of its
// own, a kind 19 approval of its own and evidence her device checks again, and the one it replaces is revoked before
// the VM stops. One she stopped is revoked by the stop, and its start is a restart too. None needs a freshness ticket. One that measures another image is refused and loses its VM alone. Once
// the policy's own not_after passed, a restart is refused before anything is asked or touched, and the enclave runs on.

package fault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// One confirmed call on the device's daemon whose steps the daemon owns, followed by cloud.status to its stop. The step
// gives up the baton while it waits, since the daemon runs them.
func fs145Follow(ctx context.Context, world *fs145World, stackId sidecar.Id, method string, params any) (*sidecar.CloudStackStatus, error) {
	if err := world.world.Call(method, params, nil); err != nil {
		return nil, err
	}
	until := time.After(sidecartest.Scaled(fs145AppTimeout))
	for {
		status := &sidecar.CloudStackStatus{}
		if err := world.world.Call(sidecar.DaemonMethodCloudStatus, &sidecar.DaemonCloudStackParams{StackId: stackId}, status); err != nil || !status.Running {
			return status, err
		}
		var err error
		world.net.Barriers().Blocking(func() {
			select {
			case <-time.After(fs145AppPoll):
			case <-until:
				err = fmt.Errorf("%s of stack %s did not end: %+v", method, stackId, status)
			case <-ctx.Done():
				err = ctx.Err()
			}
		})
		if err != nil {
			return nil, err
		}
	}
}

// The person restarts name's enclave, her phone approves it, and she goes on with it until it ends or stops. With drop
// her daemon restarts once she approved it.
func fs145RestartEnclave(ctx context.Context, world *fs145World, name string, drop bool) (*sidecar.CloudStackStatus, error) {
	stackId, err := world.stack(name)
	if err != nil {
		return nil, err
	}
	status, err := fs145Follow(ctx, world, stackId, sidecar.DaemonMethodCloudRestart, &sidecar.DaemonCloudStackParams{StackId: stackId})
	if err != nil {
		return nil, err
	}
	if err := fs145ApproveRestart(ctx, world, name, status); err != nil {
		return nil, err
	}
	if drop {
		world.world.DropWizard()
	}
	resume := &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{StackId: &stackId}}
	again := false
	for tries := 0; tries < 4; tries += 1 {
		if status, err = fs145Follow(ctx, world, stackId, sidecar.DaemonMethodCloudCreate, resume); err != nil {
			return nil, err
		}
		switch {
		case status.Pending == "admission":
			world.world.Settle()
		case status.Code == sidecar.CloudCodeUnavailable && status.Record != nil && slices.Contains(fs145AppVerifiedSteps, status.Record.Step) && !again:
			// the overlay session to a VM that has just come up, as in fs145CreateWithRerun
			again = true
		default:
			return status, nil
		}
	}
	return status, nil
}

// name's enclave of kind restarted: the next incarnation stands on the same VM, and the one before it is revoked.
func scope4Restarted(world *fs145World, cloud string, kind string, name string, drop func() bool) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		before := world.world.Stacks().Record(stackId)
		passed := fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified)
		creates := world.world.Adapter(cloud).Took("create")
		status, err := fs145RestartEnclave(ctx, world, name, drop())
		if err != nil || status.Pending != "" || status.Code != "" {
			step := ""
			if status != nil && status.Record != nil {
				step = status.Record.Step
			}
			return fmt.Errorf("%s's restart, after the step %q: %+v, %v", name, step, status, err)
		}
		world.setStopped(stackId, false)
		if err := fs145Stands(ctx, world, kind, name); err != nil {
			return err
		}
		record := world.world.Stacks().Record(stackId)
		if record.Incarnation != max(before.Incarnation, 1)+1 || *record.SidecarId == *before.SidecarId || *record.EnclaveId != *before.EnclaveId ||
			record.Resources.Names["instance"] != before.Resources.Names["instance"] || slices.Equal(record.Nonce, before.Nonce) {
			return fmt.Errorf("%s's next incarnation: %+v, after %+v", name, record, before)
		}
		if world.world.Admitted(*before.SidecarId) {
			return fmt.Errorf("%s's earlier incarnation still stands", name)
		}
		if fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified) != passed+1 || world.world.Adapter(cloud).Took("create") != creates {
			return fmt.Errorf("%s's restart verified %v and made %d stacks", name, world.world.EnclaveOutcomes(), world.world.Adapter(cloud).Took("create")-creates)
		}
		return nil
	})
}

// The person stops name's enclave: its incarnation revoked, its VM down with its disk, and no invite or start of another.
func scope4Stopped(world *fs145World, cloud string, name string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		before, invites := world.world.Stacks().Record(stackId), len(world.world.Invites())
		if err := world.world.Call(sidecar.DaemonMethodCloudStop, &sidecar.DaemonCloudStackParams{StackId: stackId}, nil); err != nil {
			return fmt.Errorf("%s's stop: %w", name, err)
		}
		world.world.Settle()
		_, held, err := fsCloudStackOf(world.fsCloudWorld, cloud, name)
		if err != nil || held == nil || held.VmDeleted || held.State != sidecartest.FakeCloudStopped {
			return fmt.Errorf("%s's VM after its stop: %+v, %v", name, held, err)
		}
		if world.world.Admitted(*before.SidecarId) {
			return fmt.Errorf("%s's incarnation still stands after its stop", name)
		}
		if after := world.world.Stacks().Record(stackId); after.Incarnation != before.Incarnation || len(world.world.Invites()) != invites {
			return fmt.Errorf("%s's stop began another incarnation: %+v", name, after)
		}
		world.setStopped(stackId, true)
		return nil
	})
}

// name's restart measures another image: refused by that check, its VM deleted alone, its disk kept and neither
// incarnation standing. The person deletes what is left.
func scope4RestartRefused(world *fs145World, cloud string, name string, fault fs145Fault) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		before := world.world.Stacks().Record(stackId)
		world.tee.armStack(stackId, fault)
		world.refuse(stackId)
		status, err := fs145RestartEnclave(ctx, world, name, false)
		if err != nil || status.Code != sidecar.CloudCodeEvidence || !strings.Contains(status.Message, "refused by the check "+fault.check+":") {
			return fmt.Errorf("%s's restart on another image: %+v, %v", name, status, err)
		}
		_, held, err := fsCloudStackOf(world.fsCloudWorld, cloud, name)
		if err != nil || held == nil || !held.VmDeleted || held.State == sidecartest.FakeCloudGone {
			return fmt.Errorf("%s's VM and disk after the refusal: %+v, %v", name, held, err)
		}
		vm := world.world.EnclaveVm(stackId)
		if vm == nil || !vm.Ended || vm.SettingsTaken || vm.Joined || vm.SidecarId == *before.SidecarId {
			return fmt.Errorf("%s's guest after the refusal: %+v", name, vm)
		}
		if _, admitted := fs145Capabilities(world, vm.SidecarId); admitted || world.world.Admitted(*before.SidecarId) {
			return fmt.Errorf("an incarnation of %s stands after the refusal", name)
		}
		world.ask(stackId)
		return fs145Delete(ctx, world, stackId, false)
	})
}

// name's restart once the policy ended: refused as such, with nothing asked of her, no invite, and the enclave running
// as it did.
func scope4RestartExpired(world *fs145World, cloud string, kind string, name string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		before, invites := world.world.Stacks().Record(stackId), len(world.world.Invites())
		restarts := world.world.Adapter(cloud).Took("restart")
		err = world.world.Call(sidecar.DaemonMethodCloudRestart, &sidecar.DaemonCloudStackParams{StackId: stackId}, nil)
		if err == nil || !strings.Contains(err.Error(), sidecar.CloudCodeEvidence) || !strings.Contains(err.Error(), "no current policy") {
			return fmt.Errorf("%s's restart under an expired policy: %v", name, err)
		}
		after := world.world.Stacks().Record(stackId)
		if after.Incarnation != before.Incarnation || !slices.Equal(after.Nonce, before.Nonce) || len(world.world.Invites()) != invites ||
			world.world.Adapter(cloud).Took("restart") != restarts {
			return errors.New(name + " was touched under an expired policy")
		}
		return fs145Stands(ctx, world, kind, name)
	})
}

// See the file header. Her daemon restarts in the middle of the restart that dropAt counts from 0, and never for one
// past them.
func Scope4OwnCloudRestart(net *Net, dropAt int) *Schedule {
	policy := &scope4Policy{}
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}}
	world.offer = func(offered *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
		policy.install(net, world, offered, settings)
	}
	drop := func(checkpoint int) func() bool {
		return func() bool {
			return checkpoint == dropAt
		}
	}
	// another image's registers on Google Cloud, where Google vouches for the firmware's own; its launch measurement on AWS
	wrongOnGoogle := fs145Fault{vector: computetest.FakeTeeFaultRtmr, check: sidecar.AttestTeeCheckMeasurement}
	wrong := fs145Fault{vector: computetest.FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckMeasurement}
	return &Schedule{Id: "SCOPE-4", Steps: []*Step{
		fs145Setup(world),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents"),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "spare on Google Cloud"),
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "spare on AWS"),
		policy.refused(world, sidecar.ComputeRemoteLapseTicketUnavailable),
		scope4Restarted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer", drop(0)),
		scope4Restarted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents", drop(1)),
		scope4Stopped(world, sidecar.CloudAws, "agents"),
		scope4Restarted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents", drop(2)),
		scope4RestartRefused(world, sidecar.CloudGcp, "spare on Google Cloud", wrongOnGoogle),
		scope4RestartRefused(world, sidecar.CloudAws, "spare on AWS", wrong),
		policy.refused(world, sidecar.ComputeRemoteLapseTicketUnavailable),
		policy.expire(world),
		scope4RestartExpired(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		scope4RestartExpired(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents"),
		fs145Teardown(world),
	}, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}
