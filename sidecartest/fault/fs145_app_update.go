//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// ENC-6's image update from an app (DESIGN-COMPUTE §11.3's D-ENC-22, §11.11's own-cloud row; owner decision 817), on
// FS-145's app world (fs145_app.go): the person moves her enclaves on Google Cloud to a newer image, make before break,
// and is told why where she cannot.
//
//	nothing newer  no card offers an update, and one asked for is refused: the enclave runs the newest image
//	a release      the policy pins a newer image on both clouds. Google Cloud's cards offer it. AWS's does not, and says
//	               so when asked; and with no sign-in for the stack nothing starts
//	denied         she says no on her phone: nothing was made, and the enclave runs on as it did
//	refused        the next VM's processor measures another image: her app names the check, that VM alone is deleted, and
//	               the enclave runs on, on its disk
//	moved          the next incarnation boots the newest image on a second VM while the first runs on with the disk; then
//	               the disk moves, the settings go, the first incarnation is revoked and its VM deleted. The enclave
//	               keeps its id, its label and its designation
//	the store      the holder of the network's store is offered the newer image as any other enclave is: its update waits
//	               for her sign-in alone, with nobody asked on the phone (owner decision 1620), and where the next VM's
//	               evidence is refused it runs on with the store on its disk. Or she moves the store home, updates and
//	               moves it back (DESIGN-COMPUTE §11.11's own-cloud row); a stop of the holder ends nothing
//
// What the schedule leaves out: the holder's next VM opening the store on the disk it was given, since a guest here mounts
// no block device, which enclave_store_reopen_test.go and its neighbors hold; the store's bytes, whose moves FS-132 and
// HOME-4 hold to every push; a move cut off on the way, which cloud_enclave_update_test.go holds at each of its steps; and
// Google Cloud's own calls, which cloud_gcp_update_test.go does.

package fault

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The two releases after fs145ImageVersion.
const (
	fs145SecondImageVersion = "2026.12.20-146"
	fs145ThirdImageVersion  = "2026.12.21-147"
)

// The person's update of name's enclave on Google Cloud, followed to its end in the app: her phone says yes, or no with
// deny. The app's refusal is the error.
func fs145AppMove(ctx context.Context, world *fs145World, kind string, name string, deny bool) (*fs145AppRun, error) {
	stackId, err := world.stack(name)
	if err != nil {
		return nil, err
	}
	plan := fs145Plan(sidecar.CloudGcp, kind)
	plan.Shape = world.shapes[sidecar.CloudGcp]
	run := &fs145AppRun{world: world, name: name, plan: &plan, want: fs145AppExpected(sidecar.CloudGcp, plan.Shape), update: true, deny: deny}
	steps, err := world.app.Update(ctx, stackId)
	if err != nil {
		return run, err
	}
	_, err = run.follow(ctx, steps)
	return run, err
}

// While the next incarnation waits for its admission the first still runs, with the disk, and the next has neither the
// disk nor the settings.
func fs145AppBeside(world *fs145World, name string, record *sidecar.CloudStackRecord) error {
	if record.Prior == nil || record.Prior.Resources == nil || record.Prior.Taken || record.Resources == nil {
		return fmt.Errorf("%s's update waits for its admission as %+v", name, record)
	}
	first, next := record.Prior.Resources.Names["instance"], record.Resources.Names["instance"]
	_, held, err := fsCloudStackOf(world.fsCloudWorld, record.Cloud, name)
	if err != nil {
		return err
	}
	if held == nil || len(held.Vms) != 2 || *held.Vms[0] != (sidecartest.FakeStackVm{Name: first, State: sidecartest.FakeCloudRunning, HasDisk: true}) ||
		*held.Vms[1] != (sidecartest.FakeStackVm{Name: next, State: sidecartest.FakeCloudRunning}) {
		return fmt.Errorf("%s's VMs before its admission: %+v", name, held)
	}
	// the guests of the updates before this one have ended
	guests := world.world.EnclaveVms(record.StackId)
	for 2 < len(guests) && guests[0].Ended {
		guests = guests[1:]
	}
	if len(guests) != 2 || guests[0].Ended || guests[0].SidecarId != record.Prior.SidecarId || !world.world.Admitted(guests[0].SidecarId) ||
		guests[1].Ended || guests[1].SidecarId != *record.SidecarId || guests[1].SettingsTaken || guests[1].Mounted {
		return fmt.Errorf("%s's guests before its admission: %+v", name, guests)
	}
	return nil
}

// name's enclave as the person's device, its cloud and its card have it, which an update that was refused must leave.
type fs145AppHeld struct {
	record *sidecar.CloudStackRecord
	vms    []*sidecartest.FakeStackVm
	guest  *sidecartest.CloudWorldEnclaveVm
}

// See fs145AppHeld.
func fs145AppHeldOf(world *fs145World, name string) (*fs145AppHeld, error) {
	stackId, err := world.stack(name)
	if err != nil {
		return nil, err
	}
	record := world.world.Stacks().Record(stackId)
	if record == nil {
		return nil, fmt.Errorf("%s has no record", name)
	}
	_, held, err := fsCloudStackOf(world.fsCloudWorld, record.Cloud, name)
	if err != nil || held == nil {
		return nil, fmt.Errorf("%s at its cloud: %+v, %w", name, held, err)
	}
	return &fs145AppHeld{record: record, vms: held.Vms, guest: world.world.EnclaveVm(stackId)}, nil
}

// Fails unless name's update was refused with code, saying says, and its enclave stands and runs as before had it.
func fs145AppRefused(world *fs145World, name string, before *fs145AppHeld, updateErr error, code string, says string) error {
	var refusal *Fs145AppError
	if !errors.As(updateErr, &refusal) || refusal.Code != code || !strings.Contains(refusal.Message, says) {
		return fmt.Errorf("the update of %s was not refused %s, %q: %w", name, code, says, updateErr)
	}
	after, err := fs145AppHeldOf(world, name)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(after, before) || len(after.vms) != 1 || after.vms[0].State != sidecartest.FakeCloudRunning || !after.vms[0].HasDisk ||
		after.guest == nil || after.guest.Ended || !world.world.Admitted(after.guest.SidecarId) {
		return fmt.Errorf("%s after its refused update: %+v, %+v, was %+v", name, after, after.guest, before)
	}
	return nil
}

// name's card in the app: it runs, says code of its last update, and offers one or not.
func fs145AppOffers(ctx context.Context, world *fs145World, name string, offered bool, code string) error {
	stackId, err := world.stack(name)
	if err != nil {
		return err
	}
	card, err := world.app.Resource(ctx, stackId)
	if err != nil {
		return err
	}
	if card.State != fs145AppRunning || card.Label == "" || card.UpdateOffered != offered || card.Code != code {
		return fmt.Errorf("%s's card shows %+v, wanted an update offered %t beside %q", name, card, offered, code)
	}
	return nil
}

// The person asks for name's update, which the device refuses before anything is asked of her phone or her cloud.
func fs145AppNoUpdate(ctx context.Context, world *fs145World, kind string, name string, code string, says string) error {
	before, err := fs145AppHeldOf(world, name)
	if err != nil {
		return err
	}
	calls := world.world.Adapter(before.record.Cloud).Took("make_next")
	_, updateErr := fs145AppMove(ctx, world, kind, name, false)
	if err := fs145AppRefused(world, name, before, updateErr, code, says); err != nil {
		return err
	}
	if world.world.Adapter(before.record.Cloud).Took("make_next") != calls {
		return fmt.Errorf("a refused update of %s made a VM", name)
	}
	return nil
}

// name's enclave of kind moved to image: the next incarnation of the same enclave on a VM of its own, which has the disk,
// the first revoked and its VM gone.
func fs145AppMoved(ctx context.Context, world *fs145World, kind string, name string, image func() *fs145Image) error {
	stackId, err := world.stack(name)
	if err != nil {
		return err
	}
	before, err := fs145AppHeldOf(world, name)
	if err != nil {
		return err
	}
	if err := world.world.SignIn(sidecar.CloudGcp, stackId); err != nil {
		return err
	}
	first := before.record.Resources.Names["instance"]
	next := fmt.Sprintf("ur-%s-%d", stackId, max(before.record.Incarnation, 1)+1)
	world.tee.boots(stackId, image())
	world.give(first)
	passed := fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified)
	calls := len(world.world.Calls())
	run, err := fs145AppMove(ctx, world, kind, name, false)
	if err != nil {
		return fmt.Errorf("the update of %s: %w", name, err)
	}
	if !run.beside {
		return fmt.Errorf("%s's two VMs were never seen side by side", name)
	}
	if err := fs145Stands(ctx, world, kind, name); err != nil {
		return err
	}
	after, err := fs145AppHeldOf(world, name)
	if err != nil {
		return err
	}
	if after.record.Incarnation != max(before.record.Incarnation, 1)+1 || *after.record.EnclaveId != *before.record.EnclaveId ||
		*after.record.SidecarId == *before.record.SidecarId || slices.Equal(after.record.Nonce, before.record.Nonce) ||
		after.record.Resources.Names["instance"] != next || after.record.Resources.Names["disk"] != before.record.Resources.Names["disk"] {
		return fmt.Errorf("%s's next incarnation: %+v, after %+v", name, after.record, before.record)
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(after.record.Bootstrap, sidecar.DefaultEnclaveFormatSettings())
	if err != nil || bootstrap.GetImageVersion() != image().version {
		return fmt.Errorf("%s's next incarnation boots %q: %w", name, bootstrap.GetImageVersion(), err)
	}
	if len(after.vms) != 1 || *after.vms[0] != (sidecartest.FakeStackVm{Name: next, State: sidecartest.FakeCloudRunning, HasDisk: true}) {
		return fmt.Errorf("%s's VMs after its update: %+v", name, after.vms)
	}
	if world.world.Admitted(*before.record.SidecarId) {
		return fmt.Errorf("%s's first incarnation still stands", name)
	}
	if fs145Outcomes(world, sidecar.SupportLogCodeEnclaveEvidenceVerified) != passed+1 {
		return fmt.Errorf("%s's update verified %v", name, world.world.EnclaveOutcomes())
	}
	// the cloud's own order: the next VM, the disk, and only then the first VM's end
	took := []string{}
	for _, call := range world.world.Calls()[calls:] {
		if call.StackId == stackId && slices.Contains([]string{"create", "stop", "restart", "make_next", "move_disk", "delete_vm", "delete"}, call.Op) {
			took = append(took, call.Op+" "+call.Vm)
		}
	}
	if !slices.Equal(took, []string{"make_next " + next, "move_disk " + next, "delete_vm " + first}) {
		return fmt.Errorf("%s's update asked the cloud for %q", name, took)
	}
	return fs145AppOffers(ctx, world, name, false, "")
}

// ENC-6's image update (the file's header). restart starts the device's daemon again between the two enclaves' moves.
func Fs145AppUpdate(net *Net, app Fs145App, restart bool) *Schedule {
	world, steps := newFs145AppWorld(app)
	var second, third *fs145Image
	image := func() *fs145Image { return second }
	person := func(body func(ctx context.Context) error) *Step {
		return fsCloudDo("person", world.fsCloudWorld, body)
	}
	steps = append(steps,
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave, "agents"),
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents on AWS"),
		person(func(ctx context.Context) error {
			for _, name := range []string{"indexer", "agents", "agents on AWS"} {
				if err := fs145AppOffers(ctx, world, name, false, ""); err != nil {
					return err
				}
			}
			return fs145AppNoUpdate(ctx, world, sidecar.CloudKindAgentsEnclave, "agents", sidecar.CloudCodeInvalid, "newest image already")
		}),
		fsCloudDo("setup", world.fsCloudWorld, func(context.Context) error {
			var err error
			second, err = world.tee.publish(fs145SecondImageVersion)
			return err
		}),
		person(func(ctx context.Context) error {
			for name, offered := range map[string]bool{"indexer": true, "agents": true, "agents on AWS": false} {
				if err := fs145AppOffers(ctx, world, name, offered, ""); err != nil {
					return err
				}
			}
			if err := fs145AppNoUpdate(ctx, world, sidecar.CloudKindAgentsEnclave, "agents on AWS", sidecar.CloudCodeNotOffered, "Google Cloud alone"); err != nil {
				return err
			}
			return fs145AppNoUpdate(ctx, world, sidecar.CloudKindAgentsEnclave, "agents", sidecar.CloudCodeSignIn, "")
		}),
		person(func(ctx context.Context) error {
			stackId, err := world.stack("agents")
			if err != nil {
				return err
			}
			before, err := fs145AppHeldOf(world, "agents")
			if err != nil {
				return err
			}
			if err := world.world.SignIn(sidecar.CloudGcp, stackId); err != nil {
				return err
			}
			_, updateErr := fs145AppMove(ctx, world, sidecar.CloudKindAgentsEnclave, "agents", true)
			if err := fs145AppRefused(world, "agents", before, updateErr, sidecar.CloudCodeDenied, "denied"); err != nil {
				return err
			}
			if made := world.world.Adapter(sidecar.CloudGcp).Took("make_next"); made != 0 {
				return fmt.Errorf("a denied update made %d VMs", made)
			}
			return fs145AppOffers(ctx, world, "agents", true, sidecar.CloudCodeDenied)
		}),
		person(func(ctx context.Context) error {
			stackId, err := world.stack("agents")
			if err != nil {
				return err
			}
			before, err := fs145AppHeldOf(world, "agents")
			if err != nil {
				return err
			}
			world.tee.boots(stackId, second)
			// another image: its firmware is endorsed, its own registers are not the policy's
			world.tee.armStack(stackId, fs145Fault{vector: computetest.FakeTeeFaultRtmr, check: sidecar.AttestTeeCheckMeasurement})
			world.give(fmt.Sprintf("ur-%s-2", stackId))
			_, updateErr := fs145AppMove(ctx, world, sidecar.CloudKindAgentsEnclave, "agents", false)
			if err := fs145AppRefused(world, "agents", before, updateErr, sidecar.CloudCodeEvidence, "refused by the check "+sidecar.AttestTeeCheckMeasurement+":"); err != nil {
				return err
			}
			guests := world.world.EnclaveVms(stackId)
			if len(guests) != 2 || !guests[1].Ended || guests[1].SettingsTaken || guests[1].Mounted || world.world.Admitted(guests[1].SidecarId) {
				return fmt.Errorf("the refused VM's guest: %+v", guests)
			}
			world.tee.armStack(stackId, fs145Fault{})
			return fs145AppOffers(ctx, world, "agents", true, sidecar.CloudCodeEvidence)
		}),
		person(func(ctx context.Context) error {
			return fs145AppMoved(ctx, world, sidecar.CloudKindAgentsEnclave, "agents", image)
		}),
	)
	if restart {
		steps = append(steps, fs145Restart(world))
	}
	steps = append(steps,
		person(func(ctx context.Context) error {
			if err := fs145AppMoved(ctx, world, sidecar.CloudKindIndexerEnclave, "indexer", image); err != nil {
				return err
			}
			return fs145AppNoUpdate(ctx, world, sidecar.CloudKindIndexerEnclave, "indexer", sidecar.CloudCodeInvalid, "newest image already")
		}),
		person(func(ctx context.Context) error {
			var err error
			if third, err = world.tee.publish(fs145ThirdImageVersion); err != nil {
				return err
			}
			machine, stackId, err := fs145AppMachine(world, "indexer")
			if err != nil {
				return err
			}
			fs145AppHolds(world, machine, false)
			if err := fs145AppOffers(ctx, world, "indexer", true, ""); err != nil {
				return err
			}
			// it is refused for her sign-in alone, as any other enclave's update is
			if err := fs145AppNoUpdate(ctx, world, sidecar.CloudKindIndexerEnclave, "indexer", sidecar.CloudCodeSignIn, ""); err != nil {
				return err
			}
			before, err := fs145AppHeldOf(world, "indexer")
			if err != nil {
				return err
			}
			if err := world.world.SignIn(sidecar.CloudGcp, stackId); err != nil {
				return err
			}
			world.tee.boots(stackId, third)
			world.tee.armStack(stackId, fs145Fault{vector: computetest.FakeTeeFaultRtmr, check: sidecar.AttestTeeCheckMeasurement})
			world.give(fmt.Sprintf("ur-%s-%d", stackId, max(before.record.Incarnation, 1)+1))
			_, updateErr := fs145AppMove(ctx, world, sidecar.CloudKindIndexerEnclave, "indexer", false)
			if err := fs145AppRefused(world, "indexer", before, updateErr, sidecar.CloudCodeEvidence, "refused by the check "+sidecar.AttestTeeCheckMeasurement+":"); err != nil {
				return err
			}
			world.tee.armStack(stackId, fs145Fault{})
			if err := fsStorageStoreIndexer(world.world.Admission(), machine, 0); err != nil {
				return fmt.Errorf("after the refused update of the store's holder: %w", err)
			}
			return fs145AppOffers(ctx, world, "indexer", true, sidecar.CloudCodeEvidence)
		}),
		person(func(ctx context.Context) error {
			home := world.world.Admission().Owner()
			first, _, err := fs145AppMachine(world, "indexer")
			if err != nil {
				return err
			}
			fs145AppHolds(world, home, false)
			fs145AppHolds(world, first, true)
			if err := fs145AppMoved(ctx, world, sidecar.CloudKindIndexerEnclave, "indexer", func() *fs145Image { return third }); err != nil {
				return fmt.Errorf("once the store is at home: %w", err)
			}
			if err := fsStorageStoreIndexer(world.world.Admission(), home, 0); err != nil {
				return fmt.Errorf("during the update: %w", err)
			}
			// it moves back to the next incarnation, which then holds it as the first did
			next, _, err := fs145AppMachine(world, "indexer")
			if err != nil {
				return err
			}
			fs145AppHolds(world, next, false)
			fs145AppHolds(world, home, true)
			if err := fsStorageStoreIndexer(world.world.Admission(), next, 0); err != nil {
				return fmt.Errorf("after the update: %w", err)
			}
			return fs145AppStop(ctx, world, "indexer", true)
		}),
	)
	return fs145AppSchedule("ENC-6 image update", world, steps)
}
