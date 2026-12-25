//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// INTEGRATION.md TEE-3, step 3 (DESIGN-COMPUTE §4.3.1, D-TEE-2; DESIGN-UI.md CL5 and CL10), on FS-145's world (fs145.go):
// an agents' enclave in the person's own Google Cloud project, on Intel TDX in us-central1. Google Cloud is its custodian,
// and says so where she picks the machine and on the machine's card, once her device verified the machine's own evidence.
// A machine that gave none has nobody named on its card, and a plain VM carries no label at all.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What her enclave's sheet and card read.
const tee3Custodian = "A1 · custodian: Google Cloud, us-central1"

// Google's least shape on its TDX machine, which the policy pins an image for at A1.
func tee3Offer(policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
	policy.Provider(sidecar.EnclaveProviderGcp).Label = sidecar.ComputeLabelA1
	settings.Cloud = sidecar.DefaultCloudSettings()
	settings.Cloud.Clouds[sidecar.CloudGcp].ShapeMachineTypes["cpu-2"] = "c3-standard-4"
	settings.OfferedMachines = true
}

// The label, the holder and the region as one line, empty where a surface shows neither label nor holder.
func tee3Line(label sidecar.ComputeLabel, holder string, region string) string {
	if label == "" && holder == "" {
		return ""
	}
	return fmt.Sprintf("%s · custodian: %s, %s", label, holder, region)
}

// The person's sheet for a machine of kind reads want, and says what the label means wherever it shows one.
func tee3Sheet(world *fs145World, kind string, want string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		plan := &sidecar.CloudPlan{}
		if err := world.world.Call(sidecar.DaemonMethodCloudPlan, &sidecar.DaemonCloudPlanParams{CloudPlanArgs: fs145Plan(sidecar.CloudGcp, kind)}, plan); err != nil {
			return err
		}
		if line := tee3Line(plan.Label, plan.Holder, plan.Region); line != want || (plan.Disclosure == "") != (want == "") {
			return fmt.Errorf("the sheet for %s reads %q, %q, wanted %q", kind, line, plan.Disclosure, want)
		}
		return nil
	})
}

// name's card, and its row in her list of machines, read want.
func tee3Card(world *fs145World, name string, want string) error {
	stackId, err := world.stack(name)
	if err != nil {
		return err
	}
	card := &sidecar.CloudStackStatus{}
	if err := world.world.Call(sidecar.DaemonMethodCloudStatus, &sidecar.DaemonCloudStackParams{StackId: stackId}, card); err != nil {
		return fmt.Errorf("%s's card: %w", name, err)
	}
	listed := []*sidecar.CloudStackStatus{}
	if err := world.world.Call(sidecar.DaemonMethodCloudStacks, &sidecar.DaemonCloudStackParams{}, &listed); err != nil {
		return fmt.Errorf("the list of machines: %w", err)
	}
	index := slices.IndexFunc(listed, func(status *sidecar.CloudStackStatus) bool { return status.StackId == stackId })
	if index < 0 {
		return fmt.Errorf("the list of machines leaves %s out", name)
	}
	for surface, status := range map[string]*sidecar.CloudStackStatus{"card": card, "row in the list": listed[index]} {
		if status.Record == nil {
			return fmt.Errorf("%s's %s holds no machine: %+v", name, surface, status)
		}
		if line := tee3Line(status.Label, status.Holder, status.Record.Region); line != want {
			return fmt.Errorf("%s's %s reads %q, wanted %q", name, surface, line, want)
		}
	}
	return nil
}

// What the member's record says of name's enclave: that it runs in her cloud with the evidence her device verified, once
// however often the wizard went on with it, and once she stops it that she did. Of each machine that gave no evidence it
// says that she removed it, once, and nothing else.
func tee3Recorded(world *fs145World, name string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		stack := world.world.Stacks().Record(stackId)
		// events are 11.12's, 2 for running, 3 for a stop and 7 for a removal
		require := func(when string, events ...uint32) error {
			entries, removed := []*protocol.EnclaveEntryBody{}, map[string]bool{}
			for _, entry := range world.world.EnclaveEntries() {
				if bytes.Equal(entry.GetEnclaveId(), stack.EnclaveId.Bytes()) {
					entries = append(entries, entry)
					continue
				}
				if entry.GetEvent() != 7 || entry.GetCause() != uint32(protocol.EnclaveStopCause_ENCLAVE_STOP_CAUSE_PERSON) || removed[string(entry.GetEnclaveId())] {
					return fmt.Errorf("her record says of a machine that gave no evidence: %v", entry)
				}
				removed[string(entry.GetEnclaveId())] = true
			}
			world.stateLock.Lock()
			refused := len(world.refused)
			world.stateLock.Unlock()
			if len(removed) != refused {
				return fmt.Errorf("her record says of %d machines that she removed them, not of %d", len(removed), refused)
			}
			held := len(entries) == len(events)
			for index := 0; held && index < len(events); index += 1 {
				entry := entries[index]
				held = entry.GetEvent() == events[index] && bytes.Equal(entry.GetEnclaveId(), stack.EnclaveId.Bytes()) &&
					bytes.Equal(entry.GetSidecarId(), stack.SidecarId.Bytes()) && entry.GetProvider() == stack.Cloud
			}
			if !held {
				return fmt.Errorf("her record says of %s, %s: %v", name, when, entries)
			}
			return nil
		}
		if err := require("which runs", 2); err != nil {
			return err
		}
		if !slices.ContainsFunc(world.world.EnclaveEntries(), func(entry *protocol.EnclaveEntryBody) bool {
			return entry.GetEvent() == 2 && entry.GetAttestation().GetLabel() == string(sidecar.ComputeLabelA1)
		}) {
			return fmt.Errorf("her record says %s runs with no %s", name, sidecar.ComputeLabelA1)
		}
		if err := world.world.Call(sidecar.DaemonMethodCloudStop, &sidecar.DaemonCloudStackParams{StackId: stackId}, nil); err != nil {
			return err
		}
		return require("which she stopped", 2, 3)
	})
}

// Her create of name on a VM that gives no evidence is refused, its card names nobody, and she deletes what is left.
func tee3Unverified(world *fs145World, name string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		if err := world.world.SignIn(sidecar.CloudGcp, sidecar.Id{}); err != nil {
			return err
		}
		world.tee.arm(fs145Fault{plain: true})
		result, createErr := fs145Create(ctx, world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, name)
		stackId, err := world.stack(name)
		if err != nil {
			return errors.Join(err, createErr)
		}
		world.refuse(stackId)
		if createErr == nil || !strings.Contains(createErr.Error(), sidecar.CloudCodeEvidence) {
			return fmt.Errorf("%s's create on a VM with no evidence: %+v, %v", name, result, createErr)
		}
		if err := tee3Card(world, name, ""); err != nil {
			return err
		}
		world.ask(stackId)
		return world.world.Call(sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId}, nil)
	})
}

// See the file header. Her daemon restarts before the checkpoint restartAt counts from 0, and never for one past them.
func Tee3OwnCloudHolder(net *Net, restartAt int) *Schedule {
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}, offer: tee3Offer}
	restart := func(checkpoint int) *Step {
		return fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
			if checkpoint == restartAt {
				world.world.DropWizard()
			}
			return nil
		})
	}
	return &Schedule{Id: "TEE-3", Steps: []*Step{
		fs145Setup(world),
		tee3Sheet(world, sidecar.CloudKindAgentsEnclave, tee3Custodian),
		tee3Sheet(world, sidecar.CloudKindIndexer, ""),
		tee3Unverified(world, "unverified"),
		restart(0),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "agents"),
		restart(1),
		fsCloudDo("person", world.fsCloudWorld, func(context.Context) error { return tee3Card(world, "agents", tee3Custodian) }),
		tee3Recorded(world, "agents"),
		fs145Teardown(world),
	}, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}
