//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// INTEGRATION.md SCOPE-4, step 1 (DESIGN-COMPUTE §5.4's table; QD-1666, QD-1688), on FS-145's world (fs145.go): enclaves
// in the person's own Google Cloud project on Intel TDX and in her AWS account on SEV-SNP. Her device holds a signed
// policy and never got a freshness ticket, which her own cloud does not ask for: both are made and admitted. A machine
// that measures another image is refused on each, and once the policy's own not_after passed no machine is made at all.
//
// Google's SEV-SNP machine is no part of it: a report through its Shielded vTPM has no caller yet (cloud_release.go).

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

// Her device's policy parts in place of the fixed policy FS-145's enclaves verify under.
type scope4Policy struct {
	device *computetest.FakePolicyDevice
	// the device's clock as its policy is judged by, which passes the policy's end alone
	clock *sidecartest.FakeClock
}

// Signs the world's policy, gives it to a device with nowhere to fetch a ticket, and has the enclaves verify under that
// device's own gate.
func (self *scope4Policy) install(net *Net, world *fs145World, policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
	self.clock = sidecartest.NewFakeClock(net.Clock().Now())
	policies, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "scope4", Clock: self.clock})
	if err != nil {
		fsTeamFailer{}.Fatal(err)
	}
	signed, err := policies.Sign(policy, computetest.FakePolicySignerPolicy)
	if err != nil {
		fsTeamFailer{}.Fatal(err)
	}
	if self.device, err = policies.NewDevice(&computetest.FakePolicyDeviceArgs{Release: signed}); err != nil {
		fsTeamFailer{}.Fatal(err)
	}
	settings.Enclaves.Policy = self.device.Gate.PolicyCurrent
	if settings.Enclaves.Attest, err = world.tee.tee.Verifier(self.device.Gate.PolicyCurrent, net.Clock()); err != nil {
		fsTeamFailer{}.Fatal(err)
	}
}

// Every operation that needs a ticket is refused on her device for reason.
func (self *scope4Policy) refused(world *fs145World, reason sidecar.ComputeRemoteLapseReason) *Step {
	return fsCloudDo("device", world.fsCloudWorld, func(ctx context.Context) error {
		for _, operation := range []sidecar.ComputeRemoteOperation{
			sidecar.ComputeRemoteEnclaveCreate, sidecar.ComputeRemoteEnclaveStart, sidecar.ComputeRemoteIndexerSeat,
		} {
			err := self.device.Gate.RemoteWork(ctx, operation)
			var lapsed *sidecar.ComputeRemoteLapsedError
			if !errors.As(err, &lapsed) || lapsed.Reason != reason {
				return fmt.Errorf("%s on her device: %v, wanted a refusal for %s", operation, err, reason)
			}
		}
		return nil
	})
}

// The policy's own end passes on her device.
func (self *scope4Policy) expire(world *fs145World) *Step {
	return fsCloudDo("device", world.fsCloudWorld, func(context.Context) error {
		policy, err := self.device.Gate.PolicyCurrent()
		if err != nil {
			return err
		}
		self.clock.Advance(policy.NotAfter().Sub(self.clock.Now()) + time.Second)
		if _, err := self.device.Gate.PolicyCurrent(); !errors.Is(err, sidecar.ErrComputePolicyNotCurrent) {
			return fmt.Errorf("the policy past its end: %v", err)
		}
		return nil
	})
}

// Her create of a kind on cloud under the expired policy is refused before anything is made there, told as the policy's own end,
// and she deletes what the device noted of it.
func scope4Expired(world *fs145World, cloud string, kind string, name string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		if err := world.world.SignIn(cloud, sidecar.Id{}); err != nil {
			return err
		}
		stacks := world.world.Stacks()
		noted, calls := stacks.StackIds(), len(world.world.Calls())
		outcomes, invites := len(world.world.EnclaveOutcomes()), len(world.world.Invites())
		result, err := fs145Create(ctx, world, cloud, kind, name)
		if err == nil || !strings.Contains(err.Error(), sidecar.CloudCodeEvidence) || !strings.Contains(err.Error(), "no current policy") {
			return fmt.Errorf("%s's create under an expired policy: %+v, %v", name, result, err)
		}
		made := slices.ContainsFunc(world.world.Calls()[calls:], func(call *sidecartest.CloudWorldCall) bool { return call.Op == "create" })
		if made || len(world.world.EnclaveOutcomes()) != outcomes || len(world.world.Invites()) != invites {
			return fmt.Errorf("%s has a machine, an invite or evidence after its refusal", name)
		}
		for _, stackId := range stacks.StackIds() {
			if slices.Contains(noted, stackId) {
				continue
			}
			record := stacks.Record(stackId)
			if record == nil || record.Step != sidecar.CloudStepNone || record.Resources != nil || record.SidecarId != nil || record.Bootstrap != nil ||
				world.world.EnclaveVm(stackId) != nil {
				return fmt.Errorf("%s got past the expired policy: %+v", name, record)
			}
			world.ask(stackId)
			if err := world.world.Call(sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId}, nil); err != nil {
				return err
			}
		}
		return nil
	})
}

// See the file header. Her daemon restarts before the checkpoint restartAt counts from 0, and never for one past them.
func Scope4OwnCloudPolicy(net *Net, restartAt int) *Schedule {
	policy := &scope4Policy{}
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}}
	world.offer = func(offered *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
		policy.install(net, world, offered, settings)
	}
	restart := func(checkpoint int) *Step {
		return fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
			if checkpoint == restartAt {
				world.world.DropWizard()
			}
			return nil
		})
	}
	// another image's registers on Google Cloud, where Google vouches for the firmware's own; its launch measurement on AWS
	wrongOnGoogle := fs145Fault{vector: computetest.FakeTeeFaultRtmr, check: sidecar.AttestTeeCheckMeasurement}
	wrong := fs145Fault{vector: computetest.FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckMeasurement}
	return &Schedule{Id: "SCOPE-4", Steps: []*Step{
		fs145Setup(world),
		policy.refused(world, sidecar.ComputeRemoteLapseTicketUnavailable),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		restart(0),
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents"),
		fs145Refused(world, sidecar.CloudGcp, "wrong image on Google Cloud", wrongOnGoogle),
		restart(1),
		fs145Refused(world, sidecar.CloudAws, "wrong image on AWS", wrong),
		policy.refused(world, sidecar.ComputeRemoteLapseTicketUnavailable),
		policy.expire(world),
		restart(2),
		policy.refused(world, sidecar.ComputeRemoteLapsePolicyExpired),
		scope4Expired(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "late on Google Cloud"),
		scope4Expired(world, sidecar.CloudAws, sidecar.CloudKindIndexerEnclave, "late on AWS"),
		fs145Teardown(world),
	}, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}
