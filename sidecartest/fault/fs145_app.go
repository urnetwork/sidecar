//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145's enclaves made from an app (INTEGRATION.md, ENC-6; DESIGN-UI's CL5, CL9 and CL10). The world, its clouds, its
// TEE and every check of a step are FS-145's (fs145.go); each create and delete is the person's act in an app attached
// to the device's daemon, and each kind-19 card is approved on their phone while the app follows the create. The app is
// the caller's (Fs145App): server's sidecare2e gives the apps' SDK, and this package's own test a daemon client.
//
//	labels      an indexer enclave on Google Cloud's TDX and an agents' enclave on AWS's SEV-SNP, each with the label,
//	            the holder and the line of its machine on the plan, on the approval card and, once the device verified
//	            the evidence and not before, on the machine's card; Google Cloud's SEV-SNP machine on the plan; and a
//	            region that has no such machine, which plans and makes nothing on either cloud
//	refused     another measurement, a rewritten boot disk, another machine's report and old collateral, on the clouds
//	            that can show each: the app says which check refused it, the VM is gone and its disk is kept
//	store       the holder of the network's store: no delete before the store moved, or before the person said "delete the
//	            store too". Its stop ends nothing in the network, whose log is on the stopped disk, and the store stays
//	            there, closed (owner decision 1620); the stop after the move revokes its device, and no delete comes
//	            before that
//	update      a newer image: fs145_app_update.go
//
// What the schedule leaves out: the store's designation and its move are the Owner's signed statements, posted as another
// of their devices posts them, since a guest here mounts no block device and so serves no store.

package fault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// An app the person works in, attached to the world's device.
type Fs145App interface {
	// Attaches to the device's daemon at its control socket.
	Open(socketPath string) error
	// The plan's sheet, before anything is made.
	Plan(ctx context.Context, plan *sidecar.CloudPlanArgs) (*Fs145AppPlan, error)
	// The person creates what the plan's sheet shows, and the app follows it: each step as the app shows it, the
	// channel closed after the last.
	Create(ctx context.Context, plan *Fs145AppPlan) (<-chan *Fs145AppResource, error)
	// The person opens the stack again, or tries it again.
	Resume(ctx context.Context, stackId sidecar.Id) (<-chan *Fs145AppResource, error)
	// The machine's card.
	Resource(ctx context.Context, stackId sidecar.Id) (*Fs145AppResource, error)
	// The person moves the enclave to the newest image, and the app follows the move as it does a create.
	Update(ctx context.Context, stackId sidecar.Id) (<-chan *Fs145AppResource, error)
	// The person stops the machine.
	Stop(ctx context.Context, stackId sidecar.Id) error
	// The person deletes the machine, and with deleteStore says "delete the store too".
	Delete(ctx context.Context, stackId sidecar.Id, deleteStore bool) error
	Close()
}

// An app whose test also reads what the steps left. Left comes after the person's last step, while the world still stands:
// names are the stacks the steps made, by what the schedule calls them.
type Fs145AppReader interface {
	Left(ctx context.Context, world *sidecartest.CloudWorld, names map[string]sidecar.Id) error
}

// A plan as the app shows it.
type Fs145AppPlan struct {
	// what Create takes
	PlanId      sidecar.Id
	MachineType string
	// tdx or sev-snp
	Confidential string
	Label        string
	Holder       string
	Disclosure   string
}

// A machine as the app shows it.
type Fs145AppResource struct {
	StackId sidecar.Id
	// creating, running, deleted, failed or one of the VM's own
	State string
	// creating's: the step under way
	Step   string
	Label  string
	Holder string
	// whether the app offers to move the enclave to a newer image
	UpdateOffered bool
	// failed's
	Code    string
	Message string
}

// A refusal as the app shows it.
type Fs145AppError struct {
	Code    string
	Message string
}

// The code and its words, as the daemon's own error reads.
func (self *Fs145AppError) Error() string {
	if strings.HasPrefix(self.Message, self.Code) {
		return self.Message
	}
	return self.Code + ": " + self.Message
}

const (
	// the app's words for a machine being made, one made and one refused
	fs145AppCreating = "creating"
	fs145AppRunning  = "running"
	fs145AppFailed   = "failed"
)

// How often a step looks at a create the app follows, and how long it follows one, in real time: the app reads the
// daemon on a real clock.
const (
	fs145AppPoll    = 20 * time.Millisecond
	fs145AppTimeout = 2 * time.Minute
)

// The steps after which the device's own check of the machine is done, so a card may name its label.
var fs145AppVerifiedSteps = []string{sidecar.CloudStepAdmit, sidecar.CloudStepDesignate}

// What the plan's sheet of an enclave on cloud must say in a machine of the shape (§4.3's labels; DESIGN-UI's CL5).
func fs145AppExpected(cloud string, shape string) *Fs145AppPlan {
	switch {
	case cloud == sidecar.CloudGcp && shape == fs145TdxShape:
		return &Fs145AppPlan{
			MachineType: "c3-standard-4", Confidential: "tdx", Label: string(sidecar.ComputeLabelA1), Holder: "Google Cloud",
			Disclosure: "Your devices check everything it boots",
		}
	case cloud == sidecar.CloudGcp:
		return &Fs145AppPlan{
			MachineType: "n2d-standard-2", Confidential: "sev-snp", Label: string(sidecar.ComputeLabelAp), Holder: "Google Cloud",
			Disclosure: "Your devices check its chip's report and its firmware. Google vouches for the rest of what it boots",
		}
	}
	return &Fs145AppPlan{
		MachineType: "m6a.large", Confidential: "sev-snp", Label: string(sidecar.ComputeLabelAp), Holder: "AWS",
		Disclosure: "AWS, and whoever holds this AWS account, could change what it boots without your devices seeing",
	}
}

// The plan's sheet in the app, which must say what the machine is.
func fs145AppPlan(ctx context.Context, world *fs145World, args *sidecar.CloudPlanArgs) (*Fs145AppPlan, error) {
	plan, err := world.app.Plan(ctx, args)
	if err != nil {
		return nil, err
	}
	want := fs145AppExpected(args.Cloud, args.Shape)
	want.PlanId = plan.PlanId
	if *plan != *want {
		return nil, fmt.Errorf("the sheet of %s's %s shows %+v, not %+v", args.Cloud, args.Shape, plan, want)
	}
	return plan, nil
}

// One create the app follows.
type fs145AppRun struct {
	world *fs145World
	name  string
	plan  *sidecar.CloudPlanArgs
	want  *Fs145AppPlan
	// the run moves an enclave that runs to the newest image (fs145_app_update.go), and the phone says no to it
	update bool
	deny   bool
	// an update showed both VMs up before the takeover
	beside bool
	// the last the app showed
	shown *Fs145AppResource
	// the kind-19 card was approved on the phone, and the person tried a create again
	approved bool
	resumed  bool
}

// The person makes name's stack from the plan's sheet, or opens it again, and follows it to its end: the phone approves
// its kind-19 card, and the network's devices apply its admission as it waits for that. Its last step, or the app's
// refusal.
func fs145AppCreate(ctx context.Context, world *fs145World, args *sidecar.CloudPlanArgs, name string) (*sidecar.CloudCreateResult, error) {
	run := &fs145AppRun{world: world, name: name, plan: args, want: fs145AppExpected(args.Cloud, args.Shape)}
	stackId, known := world.lookup(name)
	run.approved = known
	var steps <-chan *Fs145AppResource
	var err error
	if known {
		steps, err = world.app.Resume(ctx, stackId)
	} else {
		plan, planErr := fs145AppPlan(ctx, world, args)
		if planErr != nil {
			return nil, planErr
		}
		steps, err = world.app.Create(ctx, plan)
	}
	if err != nil {
		return nil, err
	}
	return run.follow(ctx, steps)
}

// Follows what the app tells of the run to its end (fs145AppCreate).
func (self *fs145AppRun) follow(ctx context.Context, steps <-chan *Fs145AppResource) (*sidecar.CloudCreateResult, error) {
	world, name := self.world, self.name
	until := time.After(sidecartest.Scaled(fs145AppTimeout))
	for {
		step, open, err := self.next(ctx, steps, until)
		if err != nil {
			return nil, err
		}
		if step != nil {
			if err := self.show(step); err != nil {
				return nil, err
			}
			switch step.State {
			case fs145AppRunning:
				if step.Code != "" {
					// an update that ended before its takeover leaves the machine it had
					return nil, &Fs145AppError{Code: step.Code, Message: step.Message}
				}
				record := world.world.Stacks().Record(step.StackId)
				if !self.approved || record == nil {
					return nil, fmt.Errorf("%s runs without its approval or its record", name)
				}
				return &sidecar.CloudCreateResult{Record: record, Label: sidecar.ComputeLabel(step.Label), Holder: step.Holder}, nil
			case fs145AppCreating:
			default:
				if again, err := self.tryAgain(ctx, step); err != nil {
					return nil, err
				} else if again != nil {
					steps = again
					continue
				}
				return nil, self.stopped(ctx, step)
			}
		}
		if !open {
			return nil, fmt.Errorf("the app left %s's create at %+v", name, self.shown)
		}
		if err := self.attend(ctx); err != nil {
			return nil, err
		}
	}
}

// The app's next word on the create, nil where it says nothing for a poll, and whether it may say more. The step gives
// up the baton while it waits, since the daemon runs the create.
func (self *fs145AppRun) next(ctx context.Context, steps <-chan *Fs145AppResource, until <-chan time.Time) (*Fs145AppResource, bool, error) {
	var step *Fs145AppResource
	var err error
	open := true
	self.world.net.Barriers().Blocking(func() {
		select {
		case step, open = <-steps:
		case <-time.After(fs145AppPoll):
		case <-until:
			err = fmt.Errorf("%s's create did not end; the app last showed %+v", self.name, self.shown)
		case <-ctx.Done():
			err = ctx.Err()
		}
	})
	return step, open, err
}

// Keeps what the app shows, and holds its label to what the device knows: none before its own check of the machine
// passed, and the plan's after.
func (self *fs145AppRun) show(step *Fs145AppResource) error {
	self.shown = step
	label, holder := "", ""
	if step.State == fs145AppRunning || slices.Contains(fs145AppVerifiedSteps, step.Step) {
		label, holder = self.want.Label, self.want.Holder
	}
	if step.Label != label || step.Holder != holder {
		return fmt.Errorf("at %s %s the app labels %s %q by %q, not %q by %q", step.State, step.Step, self.name, step.Label, step.Holder, label, holder)
	}
	return nil
}

// Presses Try again once, where the machine's evidence passed and the next step could not reach it: on T3 the overlay
// session to a machine that has just come up is real I/O (fs145CreateWithRerun). Nil for any other end.
func (self *fs145AppRun) tryAgain(ctx context.Context, step *Fs145AppResource) (<-chan *Fs145AppResource, error) {
	if self.resumed || step.Code != sidecar.CloudCodeUnavailable || !slices.Contains(fs145AppVerifiedSteps, step.Step) {
		return nil, nil
	}
	self.resumed = true
	return self.world.app.Resume(ctx, step.StackId)
}

// The refusal the app shows as the create's end. The app never says what stopped an unanswered step, so the step runs
// once more here to name it: no schedule wants such an end.
func (self *fs145AppRun) stopped(ctx context.Context, step *Fs145AppResource) error {
	refusal := &Fs145AppError{Code: step.Code, Message: step.Message}
	if step.Code != sidecar.CloudCodeUnavailable {
		return refusal
	}
	wizard, err := self.world.world.Wizard()
	if err == nil {
		_, err = wizard.Create(ctx, &sidecar.CloudCreateParams{StackId: &step.StackId})
	}
	return fmt.Errorf("at %s, which run again answers %v: %w", step.Step, err, refusal)
}

// Does what the create waits for while the daemon runs no step of it: the phone's approval of its card, once, or the
// network's devices taking its admission.
func (self *fs145AppRun) attend(ctx context.Context) error {
	if self.shown == nil || self.world.world.Stacks().Record(self.shown.StackId) == nil {
		return nil
	}
	if err := self.world.name(self.name, self.plan.Cloud); err != nil {
		return err
	}
	wizard, err := self.world.world.Wizard()
	if err != nil {
		return err
	}
	status, err := wizard.Status(ctx, self.shown.StackId)
	if err != nil {
		return fmt.Errorf("the status of %s: %w", self.name, err)
	}
	record := status.Record
	switch {
	case status.Running || status.Code != "" || record == nil:
	case status.Pending == "approval" && !self.approved && self.update:
		self.approved = true
		return fs145DecideRestart(ctx, self.world, self.name, status, !self.deny)
	case status.Pending == "approval" && !self.approved:
		return self.approve(ctx, record)
	case status.Pending == "admission" && self.update && record.SidecarId != nil && !self.world.world.Admitted(*record.SidecarId):
		if err := fs145AppBeside(self.world, self.name, record); err != nil {
			return err
		}
		self.beside = true
		self.world.world.Settle()
	case status.Pending == "admission" && record.SidecarId != nil && !self.world.world.Admitted(*record.SidecarId):
		// each settle moves the shared clock on, so one is enough
		self.world.world.Settle()
	}
	return nil
}

// The phone's approval of the create's card, which names the machine, its place and its label, with nothing made and no
// invite minted before it.
func (self *fs145AppRun) approve(ctx context.Context, record *sidecar.CloudStackRecord) error {
	approvals := self.world.approvals
	if record.ApprovalId == nil || record.EnclaveId == nil || record.Step != sidecar.CloudStepNone || record.InviteCount != 0 || record.Resources != nil {
		return fmt.Errorf("%s was not waiting for its approval alone: %+v", self.name, record)
	}
	request := approvals.Log().Request(*record.ApprovalId)
	if request == nil || request.Request == nil || request.Action == nil || request.Action.Action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) {
		return fmt.Errorf("%s has no create card", self.name)
	}
	fields := request.Action.Action.GetEnclave()
	if fields.GetProvider() != self.plan.Cloud || fields.GetRegion() != self.plan.Region || fields.GetShape() != self.plan.Shape ||
		fields.GetLabel() != self.want.Label {
		return fmt.Errorf("%s's card names %s's %s in %s as %q", self.name, fields.GetProvider(), fields.GetShape(), fields.GetRegion(), fields.GetLabel())
	}
	if _, held, err := fsCloudStackOf(self.world.fsCloudWorld, self.plan.Cloud, self.name); err != nil || held != nil {
		return fmt.Errorf("%s was made before its approval: %+v, %v", self.name, held, err)
	}
	until := time.UnixMilli(request.Request.GetNotAfterMillis())
	if err := approvals.Approve(ctx, *record.ApprovalId, 1, until, nil); err != nil {
		return err
	}
	self.approved = true
	return nil
}

// The person deletes the machine in the app; every reader then stands where the daemon does.
func fs145AppDelete(ctx context.Context, world *fs145World, stackId sidecar.Id, deleteStore bool) error {
	err := world.app.Delete(ctx, stackId, deleteStore)
	world.world.Settle()
	return err
}

// The shape FS-145's app world offers Google Cloud's TDX machine at; the default shapes name SEV-SNP ones alone.
const fs145TdxShape = "cpu-4"

// What the clouds of an app's world offer: Google Cloud's TDX machine beside its SEV-SNP one, each with an image the
// policy pins, and the machines the app's own shapes name.
func fs145AppOffer(world *fs145World) func(policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
	return func(policy *sidecar.ComputePolicy, settings *sidecartest.CloudWorldSettings) {
		snp := world.tee.tee.SnpProfile("gcp-snp-"+fs145ImageVersion, world.tee.snp)
		for _, provider := range policy.Providers {
			if provider.Id != sidecar.EnclaveProviderGcp {
				continue
			}
			provider.Cpus = append(provider.Cpus, sidecar.ComputePolicyCpuSnp)
			provider.Label = sidecar.ComputeLabelA1
			snp.GuestVersion, snp.PayloadRootSha256 = provider.Profiles[0].GuestVersion, provider.Profiles[0].PayloadRootSha256
			provider.Profiles = append(provider.Profiles, snp)
		}
		settings.OfferedMachines = true
		settings.Cloud = sidecar.DefaultCloudSettings()
		settings.Cloud.Clouds[sidecar.CloudGcp].ShapeMachineTypes[fs145TdxShape] = fs145AppExpected(sidecar.CloudGcp, fs145TdxShape).MachineType
	}
}

// The app world, the app attached to its device once it stands.
func newFs145AppWorld(app Fs145App) (*fs145World, []*Step) {
	world := &fs145World{fsCloudWorld: newFsCloudWorld(), refused: map[sidecar.Id]bool{}, app: app, shapes: map[string]string{sidecar.CloudGcp: fs145TdxShape}}
	world.offer = fs145AppOffer(world)
	return world, []*Step{fs145Setup(world), fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
		return app.Open(world.world.Host.SocketPath)
	})}
}

// steps as a schedule, what they left read by an app that asks for it, the app closed and the world ended after them, checked as FS-145 is.
func fs145AppSchedule(id string, world *fs145World, steps []*Step) *Schedule {
	if reader, ok := world.app.(Fs145AppReader); ok {
		steps = append(steps, fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
			return reader.Left(ctx, world.world, world.names())
		}))
	}
	steps = append(steps, fsCloudDo("person", world.fsCloudWorld, func(context.Context) error {
		world.app.Close()
		return nil
	}), fs145Teardown(world))
	return &Schedule{Id: id, Steps: steps, Check: []Invariant{FI(35), fs145Deletes(world)}, Tiers: []Tier{TierT2, TierT3}}
}

// The device's daemon starts again: it holds no pass, filing or sealed settings of a create it ran before.
func fs145Restart(world *fs145World) *Step {
	return fsCloudDo("device", world.fsCloudWorld, func(context.Context) error {
		world.world.DropWizard()
		return nil
	})
}

// The machine's card in the app, once made: its label and holder stay beside its state.
func fs145AppCard(world *fs145World, cloud string, shape string, name string) *Step {
	return fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		stackId, err := world.stack(name)
		if err != nil {
			return err
		}
		card, err := world.app.Resource(ctx, stackId)
		if err != nil {
			return err
		}
		want := fs145AppExpected(cloud, shape)
		if card.StackId != stackId || card.State != fs145AppRunning || card.Label != want.Label || card.Holder != want.Holder || card.Code != "" {
			return fmt.Errorf("%s's card shows %+v", name, card)
		}
		return nil
	})
}

// ENC-6's labels (the file's header). restart starts the device's daemon again between the two machines.
func Fs145AppLabels(net *Net, app Fs145App, restart bool) *Schedule {
	world, steps := newFs145AppWorld(app)
	steps = append(steps, fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
		// Google Cloud's SEV-SNP machine says that Google vouches for part of it, and a plain indexer claims nothing
		snp := fs145Plan(sidecar.CloudGcp, sidecar.CloudKindAgentsEnclave)
		if _, err := fs145AppPlan(ctx, world, &snp); err != nil {
			return err
		}
		plain := fsCloudPlan(sidecar.CloudGcp)
		if plan, err := app.Plan(ctx, &plain); err != nil || plan.Label != "" || plan.Holder != "" || plan.Disclosure != "" {
			return fmt.Errorf("a plain indexer's sheet: %+v, %v", plan, err)
		}
		// a region with none of the machines
		for cloud, region := range map[string]string{sidecar.CloudGcp: "us-east4", sidecar.CloudAws: "us-west-2"} {
			none := fs145Plan(cloud, sidecar.CloudKindIndexerEnclave)
			none.Region = region
			if shape := world.shapes[cloud]; shape != "" {
				none.Shape = shape
			}
			plan, err := app.Plan(ctx, &none)
			var refusal *Fs145AppError
			if !errors.As(err, &refusal) || refusal.Code != sidecar.CloudCodeNotOffered {
				return fmt.Errorf("a plan in %s's %s, which has no such machine: %+v, %v", cloud, region, plan, err)
			}
		}
		if records, invites := world.world.Stacks().StackIds(), world.world.Invites(); len(records) != 0 || len(invites) != 0 {
			return fmt.Errorf("the sheets alone left %d records and %d invites", len(records), len(invites))
		}
		return nil
	}),
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		fs145AppCard(world, sidecar.CloudGcp, fs145TdxShape, "indexer"),
	)
	if restart {
		steps = append(steps, fs145Restart(world))
	}
	steps = append(steps,
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents"),
		fs145AppCard(world, sidecar.CloudAws, "cpu-2", "agents"),
	)
	return fs145AppSchedule("ENC-6 labels", world, steps)
}

// ENC-6's refusals (the file's header). restart starts the device's daemon again before the third.
func Fs145AppRefusals(net *Net, app Fs145App, restart bool) *Schedule {
	world, steps := newFs145AppWorld(app)
	steps = append(steps,
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		// AMD's list is one for the whole chip family and the device keeps a sound copy a day, so its old one comes
		// before any sound one
		fs145Refused(world, sidecar.CloudAws, "aged", fs145Fault{vector: computetest.FakeTeeFaultCollateralAged, check: sidecar.AttestTeeCheckCollateral}),
		fsCloudDo("setup", world.fsCloudWorld, func(context.Context) error {
			stackId, err := world.stack("aged")
			if err != nil {
				return err
			}
			// AMD publishes a new list, as the fake does once the chip's newest report asks for no old one
			_, err = world.tee.quote(sidecar.CloudAws, stackId, fs145Fault{}, [64]byte{})
			return err
		}),
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindAgentsEnclave, "agents"),
	)
	for index, refused := range []struct {
		cloud string
		fault fs145Fault
	}{
		// firmware Google endorsed nothing of
		{cloud: sidecar.CloudGcp, fault: fs145Fault{vector: computetest.FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckCollateral}},
		{cloud: sidecar.CloudAws, fault: fs145Fault{vector: computetest.FakeTeeFaultMeasurement, check: sidecar.AttestTeeCheckMeasurement}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{vector: computetest.FakeTeeFaultRtmr, check: sidecar.AttestTeeCheckMeasurement}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{copiedOf: "indexer", check: sidecar.AttestTeeCheckBinding}},
		{cloud: sidecar.CloudAws, fault: fs145Fault{copiedOf: "agents", check: sidecar.AttestTeeCheckBinding}},
		{cloud: sidecar.CloudGcp, fault: fs145Fault{vector: computetest.FakeTeeFaultCollateralExpired, check: sidecar.AttestTeeCheckCollateral}},
	} {
		if restart && index == 2 {
			steps = append(steps, fs145Restart(world))
		}
		steps = append(steps, fs145Refused(world, refused.cloud, fmt.Sprintf("refused%d", index), refused.fault))
	}
	return fs145AppSchedule("ENC-6 refusals", world, steps)
}

// The sidecar of the machine a step named name.
func fs145AppMachine(world *fs145World, name string) (*sidecartest.AdmissionDevice, sidecar.Id, error) {
	stackId, err := world.stack(name)
	if err != nil {
		return nil, sidecar.Id{}, err
	}
	record := world.world.Stacks().Record(stackId)
	if record == nil || record.SidecarId == nil {
		return nil, sidecar.Id{}, fmt.Errorf("%s's record names no machine: %+v", name, record)
	}
	return &sidecartest.AdmissionDevice{Name: name, SidecarId: *record.SidecarId}, stackId, nil
}

// Names subject the network's store indexer, as the Owner's app does, or ends it.
func fs145AppHolds(world *fs145World, subject *sidecartest.AdmissionDevice, retire bool) {
	admission := world.world.Admission()
	admission.MustLand(fsStorageIndexerSet(admission, admission.Owner(), subject, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, retire))
	world.world.Settle()
}

// The person's stop of the machine: its VM stopped, its disk kept, and its device revoked. The one that holds the
// network's store, holds, keeps its device and the store: the log that would take the revocation is on the stopped disk
// (owner decision 1620).
func fs145AppStop(ctx context.Context, world *fs145World, name string, holds bool) error {
	machine, stackId, err := fs145AppMachine(world, name)
	if err != nil {
		return err
	}
	if err := world.app.Stop(ctx, stackId); err != nil {
		return fmt.Errorf("the stop of %s: %w", name, err)
	}
	world.world.Settle()
	row := world.world.Admission().State().SidecarRow(machine.SidecarId)
	if row == nil || (row.GetRevokedAt() == 0) != holds {
		return fmt.Errorf("%s's device after its stop, holding the store %t: %v", name, holds, row)
	}
	if holds {
		if err := fsStorageStoreIndexer(world.world.Admission(), machine, 0); err != nil {
			return fmt.Errorf("after the stop of %s: %w", name, err)
		}
	}
	_, held, err := fsCloudStackOf(world.fsCloudWorld, world.world.Stacks().Record(stackId).Cloud, name)
	if err != nil || held == nil || held.VmDeleted || held.DiskDeleted || held.State != sidecartest.FakeCloudStopped {
		return fmt.Errorf("%s after its stop: %+v, %v", name, held, err)
	}
	return nil
}

// The person's delete, which the app must refuse with code, its machine, its disk and its record as they were.
func fs145AppKept(ctx context.Context, world *fs145World, name string, deleteStore bool, code string) error {
	_, stackId, err := fs145AppMachine(world, name)
	if err != nil {
		return err
	}
	record := world.world.Stacks().Record(stackId)
	_, before, err := fsCloudStackOf(world.fsCloudWorld, record.Cloud, name)
	if err != nil || before == nil {
		return fmt.Errorf("%s before a delete: %+v, %v", name, before, err)
	}
	err = fs145AppDelete(ctx, world, stackId, deleteStore)
	var refusal *Fs145AppError
	if !errors.As(err, &refusal) || refusal.Code != code || refusal.Message == "" {
		return fmt.Errorf("the delete of %s, the store too %t, was not refused %s: %w", name, deleteStore, code, err)
	}
	_, held, err := fsCloudStackOf(world.fsCloudWorld, record.Cloud, name)
	if err != nil || held == nil || held.VmDeleted || held.DiskDeleted || held.State != before.State {
		return fmt.Errorf("%s after a refused delete: %+v, %v, was %+v", name, held, err, before)
	}
	return nil
}

// The person's delete, after which the cloud holds nothing of the machine and the device no record of it.
func fs145AppGone(ctx context.Context, world *fs145World, name string, deleteStore bool) error {
	_, stackId, err := fs145AppMachine(world, name)
	if err != nil {
		return err
	}
	cloud := world.world.Stacks().Record(stackId).Cloud
	world.ask(stackId)
	if err := fs145AppDelete(ctx, world, stackId, deleteStore); err != nil {
		return fmt.Errorf("the delete of %s: %w", name, err)
	}
	if _, held, err := fsCloudStackOf(world.fsCloudWorld, cloud, name); err != nil || held == nil || held.State != sidecartest.FakeCloudGone {
		return fmt.Errorf("%s after its delete: %+v, %v", name, held, err)
	}
	if record := world.world.Stacks().Record(stackId); record != nil {
		return fmt.Errorf("%s's record stands after its delete: %+v", name, record)
	}
	return nil
}

// ENC-6's store rules (the file's header): Google Cloud's enclave holds the store until it moves to a device at home,
// and AWS's, stopped meanwhile, until the person gives the store up. restart starts the device's daemon again while the
// first holds it.
func Fs145AppStore(net *Net, app Fs145App, restart bool) *Schedule {
	world, steps := newFs145AppWorld(app)
	steps = append(steps,
		fs145Admitted(world, sidecar.CloudGcp, sidecar.CloudKindIndexerEnclave, "indexer"),
		fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
			machine, _, err := fs145AppMachine(world, "indexer")
			if err != nil {
				return err
			}
			fs145AppHolds(world, machine, false)
			return fs145AppKept(ctx, world, "indexer", false, sidecar.CloudCodeHoldsStore)
		}),
	)
	if restart {
		steps = append(steps, fs145Restart(world))
	}
	steps = append(steps,
		fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
			machine, _, err := fs145AppMachine(world, "indexer")
			if err != nil {
				return err
			}
			// the store moved home: the enclave's device goes first, with the person's stop, then its machine
			fs145AppHolds(world, world.world.Admission().Owner(), false)
			fs145AppHolds(world, machine, true)
			if err := fs145AppKept(ctx, world, "indexer", false, sidecar.CloudCodeRevokeFirst); err != nil {
				return err
			}
			if err := fs145AppStop(ctx, world, "indexer", false); err != nil {
				return err
			}
			return fs145AppGone(ctx, world, "indexer", false)
		}),
		fs145Admitted(world, sidecar.CloudAws, sidecar.CloudKindIndexerEnclave, "second"),
		fsCloudDo("person", world.fsCloudWorld, func(ctx context.Context) error {
			machine, stackId, err := fs145AppMachine(world, "second")
			if err != nil {
				return err
			}
			fs145AppHolds(world, machine, false)
			fs145AppHolds(world, world.world.Admission().Owner(), true)
			if err := fs145AppKept(ctx, world, "second", false, sidecar.CloudCodeHoldsStore); err != nil {
				return err
			}
			// stopped, it keeps the store on its disk, which goes by the person's word alone still
			if err := fs145AppStop(ctx, world, "second", true); err != nil {
				return err
			}
			if err := fs145AppKept(ctx, world, "second", false, sidecar.CloudCodeHoldsStore); err != nil {
				return err
			}
			// the person gives the store up, which ends the machine's device with it
			world.world.AcceptStoreLoss(stackId)
			if err := fs145AppGone(ctx, world, "second", true); err != nil {
				return err
			}
			if row := world.world.Admission().State().SidecarRow(machine.SidecarId); row == nil || row.GetRevokedAt() == 0 {
				return fmt.Errorf("the device of a deleted machine is still admitted: %v", row)
			}
			return nil
		}),
	)
	return fs145AppSchedule("ENC-6 store", world, steps)
}
