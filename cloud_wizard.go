//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The cloud wizard's engine (owner decision 817; D-REPO-11; D-SDK-38's engine half; DESIGN-COMPUTE §11.3, §11.7;
// STORAGE-814 T65; FS-143, FS-144): the apps' and ur's plan, create, status, start, stop, resize and delete of a stack
// in the person's own Google Cloud project or AWS account, over a CloudAdapter that alone names the cloud.
//
// Create runs §11.7's steps for the person's cloud, each kept in the stack record (cloud_stack.go) once done, so a
// rerun on the device that began it resumes after the last step done and finds what a step made by its label, tag or
// derived name (FindStack) rather than making it twice:
//
//	invite     one single-use invite, 15 minutes at most, never pre-approved (cloud_invite.go), held in memory alone
//	create     the VM and its disk labelled with the stack id, the invite in its metadata, this device's identity in
//	           the stack's trust store (cloud_key.go, cloud_ca.go); the invite erased once the call returns. Where the
//	           person makes the stack in their console (AWS's quick-create link, CloudConsoleCreator), the step opens
//	           that page as a sign-in and answers pending CloudPendingSignIn; the cloud's Return to the app ends the
//	           sign-in, and the next create finds the stack. While no VM of the stack stands, a create the cloud refused
//	           and a page the person left are asked again as often as the person resumes, each with a fresh invite
//	boot       the VM's boot line, `ur-cloud-v1 boot sidecar_id=<32 hex> safety=<60 digits>`, read from its serial
//	           console (D-CORE-26); two different boot lines are refused; an invite that lapses before it is replaced
//	           once, where the adapter can, and then CLOUD_ENROLL
//	enroll     GET /sidecar/identity/<id>, its binding verified, a first generation on this network, its safety number
//	           the line's (cloud_create.go)
//	evidence   an enclave's evidence lines, `ur-cloud-v1 evidence <i>/<n> <base64url>`, verified through the wizard's
//	           CloudEnclaveProvider (cloud_enclave_create.go), which made B and the nonce before kind 19
//	admit      OpenCloudIndexerAdmission's approval, the person's admission card; create answers pending until the
//	           person decides, and a rerun after their decision goes on; an enclave kind's admission and settings are
//	           the provider's (cloud_enclave_create.go)
//	designate  an indexer kind designated through DesignateIndexerSidecar, as the person confirmed it; the indexer
//	           enclave through the provider
//
// No call reaches the compute balance, a reserve or gamma (D-BAL-16): the wizard holds no compute client, and the
// person's cloud bills the stack. Delete refuses CLOUD_HOLDS_STORE while the VM's sidecar holds the network's store,
// unless the person confirmed deleting it, and CLOUD_REVOKE_FIRST while the VM's sidecar is still admitted: the
// device's revocation, which ends what the sidecar could reach, runs before the VM and its disk are deleted. An enclave
// that Stop refuses, as the store's holder or amid an image update, Delete revokes itself. Share
// refuses CLOUD_NOT_SHARED: v1 shares no credential between devices (QD-1670), each device signs in itself.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What the wizard reads of its network and does there: a Sidecar, or a test's fake.
type cloudWizardNetwork interface {
	// This device's sidecar.
	cloudWizardSidecarId() (Id, error)
	// The genesis, head and holder the invite's bundle anchors the VM to.
	cloudInviteAnchor() (*CloudInviteAnchor, error)
	// The verified first-generation identity the console's boot line names, nil while the console holds none.
	cloudBootIdentity(ctx context.Context, output []byte, maxByteCount int64) (*SidecarIdentityBinding, error)
	// Opens, or finds, the admission approval of the VM's sidecar.
	OpenCloudIndexerAdmission(ctx context.Context, serialId Id, serialNumber string) (Id, error)
	// Whether the network's state admits the sidecar.
	cloudAdmitted(sidecarId Id) bool
	// Designates the VM's sidecar as the record's indexer.
	cloudDesignate(ctx context.Context, record *CloudStackRecord) error
	// Whether the network's store is on the sidecar's disk, its device revoked or not.
	cloudKeepsStore(sidecarId Id) (bool, error)
}

// What a wizard runs on.
type CloudWizardArgs struct {
	// The network's Sidecar.
	Sidecar *Sidecar
	// The adapters by cloud name; a cloud with none is not offered.
	Adapters map[string]CloudAdapter
	// Where the stack records live: the member's vault (NewCloudVaultStackStore).
	Stacks CloudStackStore
	// The device's per-stack keys and CAs.
	Keyring *CloudKeyring
	// The kept credentials.
	Credentials *CloudCredentialStore
	// Mints the VM's invite; nil refuses create at its invite step.
	Minter CloudInviteMinter
	// Verifies, admits and provisions an enclave kind's VM (cloud_enclave_create.go).
	// Without a verifier create stops before the first invite.
	Enclaves *CloudEnclaveProvider
	// The member's enclave settings, where an agents' enclave's file is kept (cloud_enclave_settings.go). Nil refuses to
	// make an agents' enclave, which reads that file before it serves an agent.
	EnclaveFiles *EnclaveSettingsStore
	// Where the member's record keeps when an agents' enclave ran and stopped (cloud_enclave_record.go); nil is Sidecar's
	// own record.
	EnclaveRecord *CloudEnclaveRecord
	// The overlay call to a verified enclave's sidecar, for its settings; nil calls over Sidecar's running dispatcher.
	EnclaveCall func(ctx context.Context, verified *CloudEnclaveVerified) (CloudEnclaveCall, error)
	// The clock Now and Wait read where they are nil; nil is RealClock.
	Clock Clock
	// The time, and the wait between two console reads; nil are Clock's.
	Now  func() time.Time
	Wait func(ctx context.Context, delay time.Duration) error
	// Nil is DefaultCloudSettings.
	Settings *CloudSettings
}

// The wizard of one network on this device. Safe for concurrent use; one create runs at a time.
type CloudWizard struct {
	args     *CloudWizardArgs
	settings *CloudSettings
	network  cloudWizardNetwork

	// One create at a time. A waiting control call can leave before the current step ends, and one the caller leaves to
	// the background (createBehind) doesn't wait: its run does.
	createGate chan struct{}

	stateLock sync.Mutex
	// Progress between the confirmed call and status reads, never a second inventory.
	creates map[Id]cloudCreateProgress
	// The stack of the create that holds the gate, nil for none, and the stacks a delete, stop, start or resize runs on:
	// never the same one (claimAct).
	creating *Id
	acts     map[Id]cloudStackAct
	// the setup sign-ins open, by id
	signIns map[Id]*CloudSignInStart
	// the enclave creates' verified passes, admissions and sealed settings, by stack (cloud_enclave_create.go)
	enclaveRuns map[Id]*cloudEnclaveRun
	// The current personal disclosure at approval and provisioning.
	enclaveDisclosure func(context.Context, string) (*ComputeDisclosureVerdict, error)
}

// A wizard on args.
func NewCloudWizard(args *CloudWizardArgs) (*CloudWizard, error) {
	if args == nil || args.Sidecar == nil {
		return nil, fmt.Errorf("%w: a wizard needs its sidecar", ErrCloud)
	}
	return newCloudWizard(args, args.Sidecar)
}

// A wizard on args over network.
func newCloudWizard(args *CloudWizardArgs, network cloudWizardNetwork) (*CloudWizard, error) {
	if args.Stacks == nil || args.Keyring == nil {
		return nil, fmt.Errorf("%w: a wizard needs its stack store and keyring", ErrCloud)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCloudSettings()
	}
	copied := *args
	clock := copied.Clock
	if clock == nil {
		clock = RealClock{}
	}
	if copied.Now == nil {
		copied.Now = clock.Now
	}
	if copied.Wait == nil {
		copied.Wait = func(ctx context.Context, delay time.Duration) error {
			return waitCloudDelay(ctx, clock, delay)
		}
	}
	return &CloudWizard{
		args: &copied, settings: settings, network: network, createGate: make(chan struct{}, 1),
		creates: map[Id]cloudCreateProgress{}, acts: map[Id]cloudStackAct{}, signIns: map[Id]*CloudSignInStart{}, enclaveRuns: map[Id]*cloudEnclaveRun{},
		enclaveDisclosure: func(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) {
			check, err := copied.Sidecar.ComputeDisclosureCheck()
			if err != nil {
				return nil, err
			}
			return check.Check(ctx, id)
		},
	}, nil
}

// Waits delay on clock, or until ctx ends.
func waitCloudDelay(ctx context.Context, clock Clock, delay time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-clock.After(delay):
		return nil
	}
}

// One cloud the wizard offers: its kinds, regions per kind and shapes.
type CloudOffer struct {
	Cloud        string              `json:"cloud"`
	Kinds        []string            `json:"kinds"`
	KindRegions  map[string][]string `json:"kind_regions"`
	Shapes       []string            `json:"shapes"`
	MachineTypes map[string]string   `json:"machine_types,omitempty"`
	SignIn       bool                `json:"sign_in"`
}

// The clouds offered: those with an adapter and a row of settings, sorted by name.
func (self *CloudWizard) Clouds() []*CloudOffer {
	offers := []*CloudOffer{}
	for cloud, adapter := range self.args.Adapters {
		offer, ok := self.settings.Clouds[cloud]
		if adapter == nil || !ok || offer == nil {
			continue
		}
		shapes := []string{}
		for shape := range offer.ShapeMachineTypes {
			shapes = append(shapes, shape)
		}
		slices.Sort(shapes)
		_, signIn := adapter.(CloudSignInAdapter)
		current := &CloudOffer{Cloud: cloud, Kinds: slices.Clone(offer.Kinds), KindRegions: offer.KindRegions, Shapes: shapes,
			MachineTypes: maps.Clone(offer.ShapeMachineTypes), SignIn: signIn}
		current.OrderEnclaveShapes()
		offers = append(offers, current)
	}
	slices.SortFunc(offers, func(a *CloudOffer, b *CloudOffer) int {
		if a.Cloud < b.Cloud {
			return -1
		}
		if b.Cloud < a.Cloud {
			return 1
		}
		return 0
	})
	return offers
}

// The adapter and offer of cloud, CLOUD_NOT_OFFERED for one with none.
func (self *CloudWizard) adapter(cloud string) (CloudAdapter, *CloudOfferSettings, error) {
	adapter := self.args.Adapters[cloud]
	offer := self.settings.Clouds[cloud]
	if adapter == nil || offer == nil || adapter.Cloud() != cloud {
		return nil, nil, cloudRefusal(CloudCodeNotOffered, "the wizard offers no such cloud")
	}
	return adapter, offer, nil
}

// The plan's offer checked against the settings: the cloud, the kind, its region, the shape and the disk's bounds.
func (self *CloudWizard) checkOffer(args *CloudPlanArgs) (CloudAdapter, error) {
	if args == nil {
		return nil, cloudRefusal(CloudCodeInvalid, "no plan")
	}
	adapter, offer, err := self.adapter(args.Cloud)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(offer.Kinds, args.Kind) {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud offers no such kind")
	}
	if !slices.Contains(offer.KindRegions[args.Kind], args.Region) {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud offers the kind in no such region")
	}
	if _, ok := offer.ShapeMachineTypes[args.Shape]; !ok {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud offers no such shape")
	}
	if args.DataDiskGiB != 0 && (args.DataDiskGiB < offer.DataDiskMinGiB || offer.DataDiskMaxGiB < args.DataDiskGiB) {
		return nil, cloudRefusal(CloudCodeNotOffered, "the data disk is out of the cloud's bounds")
	}
	return adapter, nil
}

// The plan: the offer checked, then the adapter's machine type and price.
func (self *CloudWizard) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	adapter, err := self.checkOffer(args)
	if err != nil {
		return nil, err
	}
	question := *args
	if question.DataDiskGiB == 0 {
		question.DataDiskGiB = self.settings.Clouds[args.Cloud].DataDiskMinGiB
	}
	plan, err := adapter.Plan(ctx, &question)
	if err != nil {
		return nil, err
	}
	if plan == nil || plan.Cloud != question.Cloud || plan.Kind != question.Kind || plan.Shape != question.Shape ||
		plan.Region != question.Region || plan.MachineType == "" || plan.DataDiskGiB != question.DataDiskGiB {
		return nil, fmt.Errorf("%w: the adapter answered another plan", ErrCloud)
	}
	if err := plan.Price.check(); err != nil {
		return nil, err
	}
	plan.Label, plan.Holder, plan.Disclosure = self.enclaveLabel(plan.Kind, plan.Cloud, plan.MachineType)
	return plan, nil
}

// What create is asked: a new stack's plan, or a stack to resume.
type CloudCreateParams struct {
	// A new stack's app-chosen id or the stack to resume. With neither, the wizard chooses an id.
	NewStackId *Id           `json:"new_stack_id,omitempty"`
	StackId    *Id           `json:"stack_id,omitempty"`
	Plan       CloudPlanArgs `json:"plan"`
	// A new agents' enclave's name, one word that no other enclave of the member has; empty lets the wizard name it.
	Name string `json:"name,omitempty"`
	// The indexer services the designation names ("mail", "mirror", "search"); none is search alone.
	Services []string `json:"services,omitempty"`
	// Whether the indexer holds the network's store (Community's; owner decision 816).
	Store bool `json:"store,omitempty"`
	// StackId's enclave starts as its next incarnation (cloud_enclave_restart.go), which only Restart asks.
	restart bool
	// StackId's enclave moves to a VM of the newest image (cloud_enclave_update.go), which only Update asks.
	update bool
}

// What a create waits for while the person makes the stack in their cloud's console (CloudConsoleCreator): the sign-in
// CloudCreateResult.SignIn names, which the cloud's Return to the app ends through cloud.sign_in_end.
const CloudPendingSignIn = "sign_in"

// Where a create stands.
type CloudCreateResult struct {
	Record *CloudStackRecord `json:"record"`
	// The enclave's label and holder, as CloudStackStatus holds them.
	Label  ComputeLabel `json:"label,omitempty"`
	Holder string       `json:"holder,omitempty"`
	// A background create is running. Read Status for progress (QD-1858).
	Running bool `json:"running,omitempty"`
	// What the next step waits for: "" when every step is done, "approval" for kind 19, "admission" for admission,
	// CloudPendingSignIn while the person makes the stack in their cloud's console.
	Pending string `json:"pending,omitempty"`
	// The console's sign-in a pending CloudPendingSignIn waits for: the page the app opens in the system browser, which
	// carries the VM's invite, and the id cloud.sign_in_end takes.
	SignIn *CloudSignInStart `json:"sign_in,omitempty"`
}

// The indexer services by name.
var cloudIndexerServices = map[string]protocol.IndexerService{
	"mail":   protocol.IndexerService_INDEXER_SERVICE_MAIL,
	"mirror": protocol.IndexerService_INDEXER_SERVICE_MIRROR,
	"search": protocol.IndexerService_INDEXER_SERVICE_SEARCH,
}

// Runs create's steps from where the stack record stands (the file's comment).
func (self *CloudWizard) Create(ctx context.Context, params *CloudCreateParams) (*CloudCreateResult, error) {
	return self.labeled(self.create(ctx, params, nil))
}

// Validates the device and plan and writes a new stack before the wizard starts any step.
func (self *CloudWizard) prepareCreate(ctx context.Context, params *CloudCreateParams) (*CloudStackRead, error) {
	if params == nil {
		return nil, cloudRefusal(CloudCodeInvalid, "no create")
	}
	if params.NewStackId != nil && (params.StackId != nil || *params.NewStackId == (Id{})) {
		return nil, cloudRefusal(CloudCodeInvalid, "a new stack needs its own nonzero id")
	}
	selfId, err := self.network.cloudWizardSidecarId()
	if err != nil {
		return nil, err
	}
	var read *CloudStackRead
	if params.StackId == nil {
		services := params.Services
		if len(services) == 0 {
			services = []string{"search"}
		}
		for _, service := range services {
			if _, ok := cloudIndexerServices[service]; !ok {
				return nil, cloudRefusal(CloudCodeInvalid, "no such indexer service")
			}
		}
		plan, err := self.Plan(ctx, &params.Plan)
		if err != nil {
			return nil, err
		}
		adapter, _, err := self.adapter(plan.Cloud)
		if err != nil {
			return nil, err
		}
		if err := self.checkEnclaveAdapter(plan.Kind, adapter); err != nil {
			return nil, err
		}
		var stackId Id
		if params.NewStackId != nil {
			stackId = *params.NewStackId
		} else {
			stackId = NewId()
		}
		if read, err = self.args.Stacks.Read(ctx, stackId); err != nil {
			return nil, err
		}
		if read.Record != nil || read.base != 0 {
			return nil, cloudRefusal(CloudCodeConflict, "the stack already exists")
		}
		record := &CloudStackRecord{
			Version: cloudStackVersion, StackId: stackId, Cloud: plan.Cloud, Kind: plan.Kind, Shape: plan.Shape,
			Region: plan.Region, MachineType: plan.MachineType, DataDiskGiB: plan.DataDiskGiB, Services: slices.Clone(services),
			Store: params.Store, Step: CloudStepNone, CreatorSidecarId: selfId, Devices: []CloudStackDevice{},
		}
		if record.Name, err = self.enclaveName(ctx, plan, stackId, params.Name); err != nil {
			return nil, err
		}
		if read, err = self.args.Stacks.Write(ctx, read, record); err != nil {
			return nil, err
		}
	} else {
		if read, err = self.args.Stacks.Read(ctx, *params.StackId); err != nil {
			return nil, err
		}
		if read.Record == nil {
			return nil, cloudRefusal(CloudCodeUnknownStack, "no such stack")
		}
		// an enclave's provisioning is retried from the start, never resumed on another device (QD-1669)
		if read.Record.CreatorSidecarId != selfId {
			return nil, cloudRefusal(CloudCodeInvalid, "create resumes on the device that began it")
		}
		if params.restart {
			return self.prepareRestart(ctx, read)
		}
		if params.update {
			return self.prepareUpdate(ctx, read)
		}
		if read.Record.Step == CloudStepEvidence && cloudEnclaveKind(read.Record.Kind) {
			if _, err := self.verifiedEnclaveRun(read.Record); err != nil {
				return nil, err
			}
		}
	}
	return read, nil
}

// How long step may run: StepTimeout, and for a step that waits on the VM that wait whole, so a slow first boot
// reaches its replacement invite and a slow enclave its evidence rather than the step's end.
func (self *CloudSettings) stepTimeout(step string) time.Duration {
	switch step {
	case CloudStepBoot:
		return self.StepTimeout + time.Duration(1+max(self.InviteReplacementCount, 0))*max(self.ConsoleWaitTimeout, self.InviteLifetime)
	case CloudStepEvidence:
		if self.Enclave != nil {
			return self.StepTimeout + self.Enclave.EvidenceWaitTimeout
		}
	}
	return self.StepTimeout
}

// The steps after read's, each written once done.
func (self *CloudWizard) runCreate(ctx context.Context, read *CloudStackRead) (*CloudCreateResult, error) {
	adapter, _, err := self.adapter(read.Record.Cloud)
	if err != nil {
		return nil, err
	}
	run := &cloudCreateRun{wizard: self, adapter: adapter}
	defer func() { run.invite.erase() }()
	if cloudEnclaveKind(read.Record.Kind) && read.Record.Step != CloudStepDesignate {
		stepCtx, cancel := context.WithTimeout(ctx, self.settings.StepTimeout)
		held, pending, err := run.approveEnclave(stepCtx, read)
		cancel()
		withdrawn := errors.Is(err, ErrApprovalCancelled)
		if (withdrawn || errors.Is(err, ErrApprovalDenied)) && held.Record.awaitsNext() {
			if held, err = self.denyRestart(ctx, held, adapter); err != nil {
				return nil, err
			}
			reason := "the enclave's restart was denied"
			if withdrawn {
				reason = "the enclave's restart was withdrawn"
			}
			return &CloudCreateResult{Record: held.Record}, cloudRefusal(CloudCodeDenied, reason)
		}
		if err != nil || pending != "" {
			return &CloudCreateResult{Record: held.Record, Pending: pending}, err
		}
		read = held
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		index := cloudStepIndex(read.Record.Step)
		if index < 0 {
			return nil, ErrCloudStackUnreadable
		}
		if index == len(cloudSteps)-1 {
			return &CloudCreateResult{Record: read.Record}, nil
		}
		next := cloudSteps[index+1]
		// the record is the read's own: a step works on a copy, kept only once written
		record := cloneCloudStackRecord(read.Record)
		stepCtx, cancel := context.WithTimeout(ctx, self.settings.stepTimeout(next))
		run.read = read
		pending, err := run.step(stepCtx, next, record)
		cancel()
		read = run.read
		if err != nil {
			// what the step learned before failing (an invite counted, an approval opened) is kept
			if written, writeErr := self.keepPartial(ctx, read, record); writeErr == nil {
				read = written
				if cloudUpdateFailed(read.Record, next, err) {
					// the enclave runs on as it did, on the VM it has
					restored, restoreErr := self.abandonUpdate(ctx, read, adapter)
					if restoreErr != nil {
						return &CloudCreateResult{Record: read.Record}, errors.Join(err, restoreErr)
					}
					read = restored
				} else if read, writeErr = self.undoRestart(ctx, written, next, err); writeErr != nil {
					return &CloudCreateResult{Record: written.Record}, errors.Join(err, writeErr)
				}
			}
			return &CloudCreateResult{Record: read.Record}, err
		}
		if pending != "" {
			if read, err = self.keepPartial(ctx, read, record); err != nil {
				return nil, err
			}
			return &CloudCreateResult{Record: read.Record, Pending: pending, SignIn: run.signIn}, nil
		}
		record.Step = next
		if read, err = self.args.Stacks.Write(ctx, read, record); err != nil {
			return nil, err
		}
	}
}

// Writes record where it differs from read's, keeping read's step.
func (self *CloudWizard) keepPartial(ctx context.Context, read *CloudStackRead, record *CloudStackRecord) (*CloudStackRead, error) {
	record.Step = read.Record.Step
	if cloudStackRecordsEqual(read.Record, record) {
		return read, nil
	}
	return self.args.Stacks.Write(ctx, read, record)
}

// A copy of record that shares nothing with it.
func cloneCloudStackRecord(record *CloudStackRecord) *CloudStackRecord {
	copied := *record
	copied.Services = slices.Clone(record.Services)
	copied.Devices = slices.Clone(record.Devices)
	copied.Resources = cloneCloudStackResources(record.Resources)
	if record.SidecarId != nil {
		id := *record.SidecarId
		copied.SidecarId = &id
	}
	if record.ApprovalId != nil {
		id := *record.ApprovalId
		copied.ApprovalId = &id
	}
	if record.EnclaveId != nil {
		id := *record.EnclaveId
		copied.EnclaveId = &id
	}
	copied.Bootstrap = bytes.Clone(record.Bootstrap)
	copied.Nonce = bytes.Clone(record.Nonce)
	copied.EnclaveAction = bytes.Clone(record.EnclaveAction)
	if record.Prior != nil {
		prior := *record.Prior
		prior.Bootstrap = bytes.Clone(record.Prior.Bootstrap)
		prior.Nonce = bytes.Clone(record.Prior.Nonce)
		prior.EnclaveAction = bytes.Clone(record.Prior.EnclaveAction)
		prior.Resources = cloneCloudStackResources(record.Prior.Resources)
		copied.Prior = &prior
	}
	return &copied
}

// A copy of resources that shares nothing with them, nil for nil.
func cloneCloudStackResources(resources *CloudStackResources) *CloudStackResources {
	if resources == nil {
		return nil
	}
	copied := *resources
	copied.Names = map[string]string{}
	for role, name := range resources.Names {
		copied.Names[role] = name
	}
	return &copied
}

// Whether two records encode to the same bytes.
func cloudStackRecordsEqual(a *CloudStackRecord, b *CloudStackRecord) bool {
	first, err := json.Marshal(a)
	if err != nil {
		return false
	}
	second, err := json.Marshal(b)
	return err == nil && bytes.Equal(first, second)
}

// One create's run: its adapter, the invite and console output it holds in memory alone, and the console's sign-in it
// opened, where its adapter is a CloudConsoleCreator.
type cloudCreateRun struct {
	wizard  *CloudWizard
	adapter CloudAdapter
	invite  *cloudInvite
	console []byte
	signIn  *CloudSignInStart
	// the kind 19 approval's effect key, which an enclave's settings name its incarnation's create by
	effectKey string
	// the record as the vault holds it while a step runs, which persist moves on
	read *CloudStackRead
}

// Writes what a step has learned of record before it goes on, its step not yet done: what must be known after a crash
// before the cloud is asked for more.
func (self *cloudCreateRun) persist(ctx context.Context, record *CloudStackRecord) error {
	written, err := self.wizard.keepPartial(ctx, self.read, cloneCloudStackRecord(record))
	if err != nil {
		return err
	}
	self.read = written
	return nil
}

// Runs step on record, answering what it waits for, or "" once done.
func (self *cloudCreateRun) step(ctx context.Context, step string, record *CloudStackRecord) (string, error) {
	key := hex.EncodeToString(record.StackId[:])
	switch step {
	case CloudStepInvite:
		testHookBarrier("cloud.create.invite", key)
		return "", self.mintInvite(ctx, record)
	case CloudStepCreate:
		testHookBarrier("cloud.create.create", key)
		if cloudEnclaveKind(record.Kind) {
			if _, err := self.reviewEnclave(ctx, record); err != nil {
				return "", err
			}
		}
		if record.updating() {
			testHookBarrier("cloud.update.vm", key)
			return "", self.makeNextVm(ctx, record)
		}
		if record.Prior != nil {
			testHookBarrier("cloud.restart.vm", key)
			return "", self.restartVm(ctx, record)
		}
		return self.createStack(ctx, record)
	case CloudStepBoot:
		testHookBarrier("cloud.create.boot", key)
		return "", self.awaitBoot(ctx, record)
	case CloudStepEnroll:
		testHookBarrier("cloud.create.enroll", key)
		return "", self.verifyEnrollment(ctx, record)
	case CloudStepEvidence:
		testHookBarrier("cloud.create.evidence", key)
		if self.wizard.enclaveSteps(record) {
			return "", self.enclaveEvidence(ctx, record)
		}
		if record.Kind != CloudKindIndexer {
			// cloud-attest (T70) verifies an enclave's evidence; until then no enclave is admitted
			return "", cloudRefusal(CloudCodeEvidence, "this build verifies no enclave's evidence")
		}
		return "", nil
	case CloudStepAdmit:
		testHookBarrier("cloud.create.admit", key)
		if self.wizard.enclaveSteps(record) {
			return self.enclaveAdmit(ctx, record)
		}
		return self.admit(ctx, record)
	case CloudStepDesignate:
		testHookBarrier("cloud.create.designate", key)
		if self.wizard.enclaveSteps(record) {
			return "", self.enclaveDesignate(ctx, record)
		}
		if record.Kind == CloudKindAgentsEnclave {
			return "", nil
		}
		return "", self.wizard.network.cloudDesignate(ctx, record)
	}
	return "", fmt.Errorf("%w: no such step", ErrCloud)
}

// Mints an invite into memory, counting it in the record: the first, then one replacement, then CLOUD_ENROLL.
func (self *cloudCreateRun) mintInvite(ctx context.Context, record *CloudStackRecord) error {
	settings := self.wizard.settings
	if settings.InviteReplacementCount+1 <= record.InviteCount {
		return cloudRefusal(CloudCodeEnroll, "the VM did not enroll before its invites lapsed")
	}
	if self.wizard.args.Minter == nil {
		return cloudRefusal(CloudCodeNotOffered, "no invite minter on this device")
	}
	anchor, err := self.wizard.network.cloudInviteAnchor()
	if err != nil {
		return err
	}
	var key *AuthKey
	if record.Kind == CloudKindIndexerEnclave {
		minter, ok := self.wizard.args.Minter.(CloudIndexerInviteMinter)
		if !ok || record.EnclaveId == nil || *record.EnclaveId == (Id{}) {
			return cloudRefusal(CloudCodeNotOffered, "the network indexer needs authority for its enclave tags")
		}
		key, err = minter.MintCloudIndexerInvite(ctx, settings.InviteLifetime, *record.EnclaveId)
	} else {
		key, err = self.wizard.args.Minter.MintCloudInvite(ctx, settings.InviteLifetime)
	}
	if err != nil {
		return err
	}
	text, err := formatCloudInvite(key, anchor)
	if err != nil {
		return err
	}
	now := self.wizard.args.Now()
	waiting, err := HoldWait(&HarnessWait{Row: "K-48", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall,
		On: "the cloud VM to enroll", Deadline: now.Add(settings.InviteLifetime)}, now)
	if err != nil {
		return err
	}
	self.invite.erase()
	self.invite = &cloudInvite{text: text, expiresAt: waiting.Deadline}
	record.InviteCount += 1
	record.InviteExpiresMs = self.invite.expiresAt.UnixMilli()
	return nil
}

// Tries call up to StepTryCount times while it fails with no refusal and ctx lives.
func (self *cloudCreateRun) try(ctx context.Context, call func() error) error {
	var err error
	for range self.wizard.settings.StepTryCount {
		if err = call(); err == nil || errors.Is(err, ErrCloud) || ctx.Err() != nil {
			return err
		}
	}
	return err
}

// Finds the stack by its label, else creates it with the invite and this device's identity, or, for an adapter whose
// stack the person makes in their console, opens that console's page and answers CloudPendingSignIn.
func (self *cloudCreateRun) createStack(ctx context.Context, record *CloudStackRecord) (string, error) {
	selfId, err := self.wizard.network.cloudWizardSidecarId()
	if err != nil {
		return "", err
	}
	identity, err := self.wizard.args.Keyring.Identity(record.StackId, selfId, true)
	if err != nil {
		return "", err
	}
	var found *CloudStackResources
	if err := self.try(ctx, func() error {
		found, err = findCloudStack(ctx, self.adapter, record)
		return err
	}); err != nil {
		return "", err
	}
	if found == nil {
		// a resumed run lost its invite with its memory, and a refused create spent it: another is minted
		if self.invite == nil || !self.wizard.args.Now().Before(self.invite.expiresAt) {
			// The count bounds what one VM may let lapse, and no VM of this stack stands. Counted on, two refusals for a
			// quota, or two console pages left unfinished, would end the stack for a VM that was never made.
			record.InviteCount = 0
			if err := self.mintInvite(ctx, record); err != nil {
				return "", err
			}
		}
		plan := &CloudPlan{
			Cloud: record.Cloud, Kind: record.Kind, Shape: record.Shape, Region: record.Region,
			MachineType: record.MachineType, DataDiskGiB: record.DataDiskGiB,
		}
		if picker, ok := self.adapter.(CloudAccountAdapter); ok {
			// known before the cloud is asked for anything, or a create that stops half way leaves a disk that bills in an
			// account nothing names
			if record.Account == "" {
				if record.Account, err = picker.CreateAccount(record.StackId); err != nil {
					return "", err
				}
			}
			if err := self.persist(ctx, record); err != nil {
				return "", err
			}
		}
		args := &CloudCreateArgs{
			StackId: record.StackId, Plan: plan, Account: record.Account, Invite: self.invite.text, Identity: identity,
			Bootstrap: bytes.Clone(record.Bootstrap), Nonce: bytes.Clone(record.Nonce),
		}
		if creator, ok := self.adapter.(CloudConsoleCreator); ok {
			start, err := creator.BeginConsoleCreate(ctx, args)
			// the invite is the console page's now, whatever the answer
			self.invite.erase()
			if err != nil {
				return "", err
			}
			if self.signIn, err = self.wizard.openSignIn(start, record.Cloud, record.StackId); err != nil {
				return "", err
			}
			return CloudPendingSignIn, nil
		}
		created, err := self.adapter.CreateStack(ctx, args)
		// the invite is the VM's now, whatever the answer
		self.invite.erase()
		if err != nil {
			return "", err
		}
		found = created
	}
	if found == nil || found.StackId != record.StackId || found.Cloud != record.Cloud ||
		(cloudEnclaveKind(record.Kind) && found.Region != record.Region) {
		return "", fmt.Errorf("%w: the adapter answered another stack", ErrCloud)
	}
	record.Resources, record.Account = found, ""
	if !slices.ContainsFunc(record.Devices, func(device CloudStackDevice) bool { return device.SidecarId == selfId }) {
		record.Devices = append(record.Devices, CloudStackDevice{SidecarId: selfId, CertificateSha256: identity.CertificateSha256})
	}
	return "", nil
}

// The stack as its cloud finds it, in the account its create went to where the record names one.
func findCloudStack(ctx context.Context, adapter CloudAdapter, record *CloudStackRecord) (*CloudStackResources, error) {
	if picker, ok := adapter.(CloudAccountAdapter); ok && record.Account != "" {
		return picker.FindStackIn(ctx, record.StackId, record.Account)
	}
	return adapter.FindStack(ctx, record.StackId)
}

// Reads the serial console until its boot line, replacing a lapsed invite once where the adapter can.
func (self *cloudCreateRun) awaitBoot(ctx context.Context, record *CloudStackRecord) error {
	settings := self.wizard.settings
	if record.Resources == nil {
		return fmt.Errorf("%w: no resources to boot", ErrCloud)
	}
	if 1 < record.InviteCount {
		if err := self.startStopped(ctx, record); err != nil {
			return err
		}
	}
	deadline := self.wizard.args.Now().Add(settings.ConsoleWaitTimeout)
	for {
		output, err := self.adapter.ReadConsole(ctx, record.Resources, settings.ConsoleReadMaxByteCount)
		if err != nil && errors.Is(err, ErrCloud) {
			return err
		}
		if err == nil {
			output = cloudRecordConsole(record, output)
			observed, found, err := ParseCloudBootConsole(output, settings.ConsoleReadMaxByteCount)
			if err != nil {
				return cloudRefusal(CloudCodeConsole, "the serial console's boot lines are refused")
			}
			if found {
				self.console = output
				id := observed.SidecarId
				record.SidecarId = &id
				record.SafetyNumber = observed.SafetyNumber
				return nil
			}
		}
		now := self.wizard.args.Now()
		if 0 < record.InviteExpiresMs && !now.Before(time.UnixMilli(record.InviteExpiresMs)) {
			replacer, ok := self.adapter.(CloudInviteReplacer)
			if !ok {
				return cloudRefusal(CloudCodeEnroll, "the VM did not enroll before its invite lapsed")
			}
			if err := self.mintInvite(ctx, record); err != nil {
				return err
			}
			err := replacer.ReplaceInvite(ctx, record.Resources, self.invite.text)
			self.invite.erase()
			if err != nil {
				return err
			}
			deadline = now.Add(settings.ConsoleWaitTimeout)
		}
		if !now.Before(deadline) {
			return cloudRefusal(CloudCodeEnroll, "the VM wrote no boot line in time")
		}
		if err := self.wizard.args.Wait(ctx, settings.ConsolePollInterval); err != nil {
			return err
		}
	}
}

// Starts the VM where its cloud says it is stopped: AWS writes a replaced invite while the VM is stopped, so a create cut
// off there goes on with the start. A state that does not read waits for the console's boot line as any other VM.
func (self *cloudCreateRun) startStopped(ctx context.Context, record *CloudStackRecord) error {
	status, err := self.adapter.Status(ctx, record.Resources)
	if err != nil || status == nil || status.State != "stopped" {
		return ctx.Err()
	}
	return self.adapter.Start(ctx, record.Resources)
}

// Verifies the boot line's sidecar against the identity the network holds for it.
func (self *cloudCreateRun) verifyEnrollment(ctx context.Context, record *CloudStackRecord) error {
	settings := self.wizard.settings
	if record.SidecarId == nil || record.Resources == nil {
		return fmt.Errorf("%w: no boot line to verify", ErrCloud)
	}
	if self.console == nil {
		output, err := self.adapter.ReadConsole(ctx, record.Resources, settings.ConsoleReadMaxByteCount)
		if err != nil {
			return err
		}
		self.console = cloudRecordConsole(record, output)
	}
	binding, err := self.wizard.network.cloudBootIdentity(ctx, self.console, settings.ConsoleReadMaxByteCount)
	switch {
	case errors.Is(err, errCloudBootIdentity), errors.Is(err, ErrCloudBootConsoleConflict), errors.Is(err, ErrCloudBootConsoleRecord):
		return cloudRefusal(CloudCodeConsole, "the boot line does not match the identity the network holds")
	case err != nil:
		return err
	case binding == nil || binding.SidecarId != *record.SidecarId:
		return cloudRefusal(CloudCodeConsole, "the boot line does not match the identity the network holds")
	}
	return nil
}

// The admission: done once the network admits the VM's sidecar; until then its approval opened, pending.
func (self *cloudCreateRun) admit(ctx context.Context, record *CloudStackRecord) (string, error) {
	if record.SidecarId == nil {
		return "", fmt.Errorf("%w: no sidecar to admit", ErrCloud)
	}
	network := self.wizard.network
	if network.cloudAdmitted(*record.SidecarId) {
		return "", nil
	}
	approvalId, err := network.OpenCloudIndexerAdmission(ctx, *record.SidecarId, record.SafetyNumber)
	switch {
	case errors.Is(err, ErrCloudIndexerAdmissionDenied):
		return "", cloudRefusal(CloudCodeDenied, "the VM's admission was denied")
	case errors.Is(err, ErrCloudIndexerAdmissionDecided):
		// approved here, not yet in the verified state
		return "admission", nil
	case errors.Is(err, ErrCloudIndexerSerial):
		return "", cloudRefusal(CloudCodeConsole, "the boot line does not match the identity the network holds")
	case err != nil:
		return "", err
	}
	record.ApprovalId = &approvalId
	return "admission", nil
}

// A stack's progress and its VM's state. A device inventory keeps a row even if the record or VM no longer reads.
type CloudStackStatus struct {
	StackId Id                `json:"stack_id"`
	Record  *CloudStackRecord `json:"record,omitempty"`
	Vm      *CloudVmStatus    `json:"vm,omitempty"`
	// An enclave's label (CL10) and who holds its machine, once this member's device verified its evidence; empty before
	// that and for an indexer.
	Label  ComputeLabel `json:"label,omitempty"`
	Holder string       `json:"holder,omitempty"`
	// Whether the person may move the enclave to a newer image from this device (cloud.update).
	Update  bool   `json:"update,omitempty"`
	Running bool   `json:"running,omitempty"`
	Pending string `json:"pending,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// The stack's record and the VM's state.
func (self *CloudWizard) Status(ctx context.Context, stackId Id) (*CloudStackStatus, error) {
	status, err := self.stackStatus(ctx, stackId, false)
	if err != nil {
		return nil, err
	}
	return status, nil
}

// The stack's read and adapter, CLOUD_UNKNOWN_STACK where the vault holds none.
func (self *CloudWizard) readStack(ctx context.Context, stackId Id) (*CloudStackRead, CloudAdapter, error) {
	read, err := self.args.Stacks.Read(ctx, stackId)
	if err != nil {
		return nil, nil, err
	}
	if read.Record == nil {
		return nil, nil, cloudRefusal(CloudCodeUnknownStack, "no such stack")
	}
	adapter, _, err := self.adapter(read.Record.Cloud)
	if err != nil {
		return nil, nil, err
	}
	return read, adapter, nil
}

// The stack's resources, refusing a stack create has not made yet.
func (self *CloudWizard) resources(ctx context.Context, stackId Id) (*CloudStackRead, CloudAdapter, error) {
	read, adapter, err := self.readStack(ctx, stackId)
	if err != nil {
		return nil, nil, err
	}
	if read.Record.Resources == nil {
		return nil, nil, cloudRefusal(CloudCodeInvalid, "create has not made the stack yet")
	}
	return read, adapter, nil
}

// Starts the stack's VM. An enclave's starts as its next incarnation, in the background as BeginRestart
// (cloud_enclave_restart.go), since what its VM last booted with is spent; the caller follows it by Status.
func (self *CloudWizard) Start(ctx context.Context, stackId Id) error {
	return self.start(ctx, stackId, func(run func(context.Context)) bool {
		go run(ctx)
		return true
	})
}

// Start, an enclave's steps run by launch. One whose VM runs its standing incarnation is left as it is.
func (self *CloudWizard) start(ctx context.Context, stackId Id, launch func(run func(context.Context)) bool) error {
	read, adapter, err := self.resources(ctx, stackId)
	if err != nil {
		return err
	}
	if cloudEnclaveKind(read.Record.Kind) {
		runs, err := self.enclaveRunsNow(ctx, read.Record, adapter)
		if err != nil || runs {
			return err
		}
		_, err = self.create(ctx, &CloudCreateParams{StackId: &stackId, restart: true}, launch)
		return err
	}
	end, err := self.claimAct(stackId, cloudStackActStart)
	if err != nil {
		return err
	}
	defer end()
	if read, adapter, err = self.resources(ctx, stackId); err != nil {
		return err
	}
	return adapter.Start(ctx, read.Record.Resources)
}

// Stops the stack's VM. An enclave's incarnation ends with it, revoked first (§11.11), so its next start is another.
// Refused while a create, restart or image update of the stack runs here, which would start the VM again, and none
// begins meanwhile (claimAct).
func (self *CloudWizard) Stop(ctx context.Context, stackId Id) error {
	end, err := self.claimAct(stackId, cloudStackActStop)
	if err != nil {
		return err
	}
	defer end()
	read, adapter, err := self.resources(ctx, stackId)
	if err != nil {
		return err
	}
	if read.Record.updating() {
		return errCloudUpdating
	}
	if self.enclaveSteps(read.Record) {
		if err := self.endForStop(ctx, read.Record); err != nil {
			return err
		}
	}
	return adapter.Stop(ctx, read.Record.Resources)
}

// Moves the stack to shape and grows its disk to dataDiskGiB (0: unchanged), as the plan would offer them. Refused while
// a create, restart or image update of the stack runs here, which boots the VM and writes its record too, and none begins
// meanwhile (claimAct).
func (self *CloudWizard) Resize(ctx context.Context, stackId Id, shape string, dataDiskGiB int64) (*CloudStackRecord, error) {
	end, err := self.claimAct(stackId, cloudStackActResize)
	if err != nil {
		return nil, err
	}
	defer end()
	read, adapter, err := self.resources(ctx, stackId)
	if err != nil {
		return nil, err
	}
	if read.Record.updating() {
		return nil, errCloudUpdating
	}
	record := cloneCloudStackRecord(read.Record)
	if dataDiskGiB != 0 && dataDiskGiB < record.DataDiskGiB {
		return nil, cloudRefusal(CloudCodeInvalid, "a data disk never shrinks")
	}
	disk := dataDiskGiB
	if disk == 0 {
		disk = record.DataDiskGiB
	}
	plan, err := self.Plan(ctx, &CloudPlanArgs{Cloud: record.Cloud, Kind: record.Kind, Shape: shape, Region: record.Region, DataDiskGiB: disk})
	if err != nil {
		return nil, err
	}
	if err := adapter.Resize(ctx, record.Resources, plan.MachineType, plan.DataDiskGiB); err != nil {
		return nil, err
	}
	record.Shape, record.MachineType, record.DataDiskGiB = plan.Shape, plan.MachineType, plan.DataDiskGiB
	written, err := self.args.Stacks.Write(ctx, read, record)
	if err != nil {
		return nil, err
	}
	return written.Record, nil
}

// Deletes the stack (the file's comment): the store's holder only on the person's confirmation, the VM's sidecar
// revoked first, then the VM and its disk, then this device's key, CA and credential for it, then its record. Refused
// while a create, restart or image update of the stack runs here, and none begins meanwhile (claimAct).
func (self *CloudWizard) Delete(ctx context.Context, stackId Id, deleteStore bool) error {
	end, err := self.claimAct(stackId, cloudStackActDelete)
	if err != nil {
		return err
	}
	defer end()
	read, adapter, err := self.readStack(ctx, stackId)
	if err != nil {
		return err
	}
	record := read.Record
	holds := false
	for _, sidecarId := range record.sidecarIds() {
		// its device is revoked before the VM goes, so a revoked holder's delete asks too
		keeps, err := self.network.cloudKeepsStore(sidecarId)
		if err != nil {
			return err
		}
		if keeps && !deleteStore {
			return cloudRefusal(CloudCodeHoldsStore, "the VM's sidecar holds the network's store: move it first, or confirm deleting it")
		}
		holds = holds || keeps
	}
	if stands, err := self.stillStands(record); err != nil {
		return err
	} else if stands && (holds || record.updating()) && self.enclaveSteps(record) {
		// Stop refuses a store's holder and an enclave whose image update is under way, and no screen of devices lists an
		// enclave, so the person's delete, with their word that a store goes too, is what ends it
		if err := self.end(ctx, record); err != nil {
			return err
		}
	} else if stands {
		return cloudRefusal(CloudCodeRevokeFirst, "revoke the VM's device before its VM and disk are deleted")
	}
	resources := record.Resources
	if resources == nil {
		// a create that made the stack before its record kept it
		if resources, err = findCloudStack(ctx, adapter, record); err != nil {
			return err
		}
	}
	key := hex.EncodeToString(stackId[:])
	testHookBarrier("cloud.delete.vm", key)
	if record.updating() {
		// both VMs of an image update, before the disk one of them has
		if err := deleteCloudVm(ctx, adapter, record.Prior.Resources); err != nil {
			return err
		}
	}
	if resources != nil {
		if err := adapter.Delete(ctx, resources); err != nil {
			return err
		}
	} else if partial, ok := adapter.(CloudPartialStackDeleter); ok {
		if err := partial.DeletePartialStack(ctx, stackId, record.Account, record.Region); err != nil {
			return err
		}
	}
	if err := self.args.Keyring.Delete(stackId); err != nil {
		return err
	}
	if err := self.args.Credentials.Delete(stackId); err != nil {
		return err
	}
	// before the record, so a delete that stops here is run again from it
	if err := self.removeEnclaveSettings(ctx, record); err != nil {
		return err
	}
	if _, err = self.args.Stacks.Write(ctx, read, nil); err != nil {
		return err
	}
	self.dropEnclaveRun(stackId)
	self.setCreateProgress(stackId, cloudCreateProgress{})
	return nil
}

// Share's engine half: refused, since v1 shares no cloud credential between devices (QD-1670); the other device signs
// in itself (cloud.sign_in_begin with the stack's id).
func (self *CloudWizard) Share(ctx context.Context, stackId Id) error {
	return cloudRefusal(CloudCodeNotShared, "each device that manages the stack signs in itself")
}

// Resolves an existing sign-in from this network's member vault before the device has a credential, and the record it
// was resolved from.
func (self *CloudWizard) signInScope(ctx context.Context, stackId Id) (*cloudSignInScope, *CloudStackRecord, error) {
	sidecarId, err := self.network.cloudWizardSidecarId()
	if err != nil {
		return nil, nil, err
	}
	read, err := self.args.Stacks.Read(ctx, stackId)
	if err != nil {
		return nil, nil, err
	}
	if read == nil || read.Record == nil {
		return nil, nil, cloudRefusal(CloudCodeUnknownStack, "no such stack")
	}
	record := read.Record
	if err := record.check(stackId, self.settings); err != nil {
		return nil, nil, err
	}
	if read.StackId != stackId || sidecarId == (Id{}) || record.CreatorSidecarId == (Id{}) ||
		read.sidecarId != (Id{}) && read.sidecarId != sidecarId {
		return nil, nil, ErrCloudStackUnreadable
	}
	if _, err := self.checkOffer(&CloudPlanArgs{Cloud: record.Cloud, Kind: record.Kind, Region: record.Region,
		Shape: record.Shape, DataDiskGiB: record.DataDiskGiB}); err != nil {
		return nil, nil, err
	}
	scope := &cloudSignInScope{sidecarId: sidecarId, vaultId: read.vaultId, memberId: read.memberId, creatorId: record.CreatorSidecarId,
		cloud: record.Cloud, region: record.Region, kind: record.Kind}
	if resources := record.Resources; resources != nil {
		if resources.Cloud != record.Cloud || resources.Region != record.Region || resources.Account == "" ||
			record.Cloud == CloudGcp && !cloudGcpIsProjectId(resources.Account) ||
			record.Cloud == CloudAws && !cloudAwsAccountPattern.MatchString(resources.Account) {
			return nil, nil, ErrCloudStackUnreadable
		}
		scope.account = resources.Account
	} else if sidecarId != record.CreatorSidecarId || cloudStepIndex(CloudStepInvite) < cloudStepIndex(record.Step) {
		return nil, nil, cloudRefusal(CloudCodeInvalid, "only the creator signs in before the stack is made")
	} else {
		// a create that began in an account is gone on with, or deleted, there alone
		scope.account, scope.stopped = record.Account, record.Account != ""
	}
	return scope, record, nil
}

// Begins a setup sign-in on the selected adapter. The caller keeps its own args.
func (self *CloudWizard) SignInBegin(ctx context.Context, args *CloudSignInBeginArgs) (*CloudSignInStart, error) {
	if args == nil {
		return nil, cloudRefusal(CloudCodeInvalid, "no sign-in")
	}
	resolved := *args
	var scope *cloudSignInScope
	if args.StackId != (Id{}) {
		var err error
		if scope, resolved.record, err = self.signInScope(ctx, args.StackId); err != nil {
			return nil, err
		}
		if scope.account == "" && (args.Cloud == "" || args.Region == "") {
			return nil, cloudRefusal(CloudCodeInvalid, "a stopped create needs an explicit cloud and region")
		}
		if args.Cloud != "" && args.Cloud != scope.cloud || args.Region != "" && args.Region != scope.region {
			return nil, cloudRefusal(CloudCodeInvalid, "the cloud or region is not this stack's")
		}
		resolved.Cloud, resolved.Region = scope.cloud, scope.region
	}
	adapter, _, err := self.adapter(resolved.Cloud)
	if err != nil {
		return nil, err
	}
	signIn, ok := adapter.(CloudSignInAdapter)
	if !ok {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud's adapter has no sign-in on this device")
	}
	start, err := signIn.BeginSignIn(ctx, &resolved)
	if err != nil {
		return nil, err
	}
	if start != nil {
		start.scope = scope
	}
	return self.openSignIn(start, resolved.Cloud, resolved.StackId)
}

// Holds start, an adapter's sign-in begun on cloud for stackId (the zero Id for a new stack), until SignInEnd or its
// lapse, with an id and a lapse of its own; refused past SignInMaxCount open at once.
func (self *CloudWizard) openSignIn(start *CloudSignInStart, cloud string, stackId Id) (*CloudSignInStart, error) {
	if start == nil || start.Url == "" {
		return nil, fmt.Errorf("%w: the adapter began no sign-in", ErrCloud)
	}
	now := self.args.Now()
	start.SignInId = NewId()
	start.Cloud = cloud
	start.ExpiresMs = now.Add(self.settings.SignInLifetime).UnixMilli()
	start.stackId = stackId
	if scope := start.scope; scope != nil {
		lapse := time.UnixMilli(start.ExpiresMs)
		start.current = func(ctx context.Context) error {
			current, _, err := self.signInScope(ctx, stackId)
			if err != nil {
				return err
			}
			if *current != *scope || !self.args.Now().Before(lapse) {
				return cloudRefusal(CloudCodeSignIn, "the sign-in lapsed or the device or stack changed")
			}
			return ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for id, open := range self.signIns {
		if !now.Before(time.UnixMilli(open.ExpiresMs)) {
			delete(self.signIns, id)
		}
	}
	if self.settings.SignInMaxCount <= len(self.signIns) {
		return nil, cloudRefusal(CloudCodeInvalid, "too many sign-ins are open")
	}
	self.signIns[start.SignInId] = start
	opened := *start
	return &opened, nil
}

// Ends a setup sign-in with what came back, keeping the device's credential for the stack.
func (self *CloudWizard) SignInEnd(ctx context.Context, signInId Id, answer string) (*CloudCredential, error) {
	start := func() *CloudSignInStart {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		start := self.signIns[signInId]
		delete(self.signIns, signInId)
		return start
	}()
	if start == nil || !self.args.Now().Before(time.UnixMilli(start.ExpiresMs)) {
		return nil, cloudRefusal(CloudCodeSignIn, "no such sign-in is open")
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	adapter, _, err := self.adapter(start.Cloud)
	if err != nil {
		return nil, err
	}
	signIn, ok := adapter.(CloudSignInAdapter)
	if !ok {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud's adapter has no sign-in on this device")
	}
	start.recordDevice = self.recordCloudDevice
	credential, err := signIn.EndSignIn(ctx, start, answer)
	if err != nil {
		return nil, cloudReauthorizationError(err)
	}
	if credential == nil || credential.Cloud != start.Cloud || (start.stackId != (Id{}) && credential.StackId != start.stackId) {
		return nil, fmt.Errorf("%w: the adapter answered another stack's credential", ErrCloud)
	}
	if scope := start.scope; scope != nil && (scope.account != "" && credential.Account != scope.account ||
		credential.Region != "" && credential.Region != scope.region) {
		return nil, cloudRefusal(CloudCodeSignIn, "the credential names another account or region")
	}
	// a new stack's sign-in keeps nothing here: the adapter holds its setup until CreateStack keeps the device's
	// credential for the stack it made (question cloud-gcp-setup-sign-in-new-stack, QD-1857)
	if credential.StackId == (Id{}) {
		return credential, nil
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	if err := self.recordCloudDevice(ctx, credential); err != nil {
		return nil, err
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	if err := self.args.Credentials.Put(credential); err != nil {
		return nil, err
	}
	self.clearCloudRefusals()
	return credential, nil
}

// The places the open sign-in signInId lets a stack go, for the person to pick one before SignInEnd (DESIGN-UI CL2:
// GCP's projects and whether billing is on in each), read with the sign-in's own token once it came back: redirectUrl,
// or "" where the device's loopback took it. The sign-in stays open (QD-1857).
func (self *CloudWizard) SignInProjects(ctx context.Context, signInId Id, redirectUrl string) ([]*CloudProject, error) {
	start := func() *CloudSignInStart {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.signIns[signInId]
	}()
	if start == nil || !self.args.Now().Before(time.UnixMilli(start.ExpiresMs)) {
		return nil, cloudRefusal(CloudCodeSignIn, "no such sign-in is open")
	}
	if start.scope != nil && start.scope.account != "" {
		return nil, cloudRefusal(CloudCodeInvalid, "the existing stack already names its project")
	}
	if err := start.checkScope(ctx); err != nil {
		return nil, err
	}
	adapter, _, err := self.adapter(start.Cloud)
	if err != nil {
		return nil, err
	}
	lister, ok := adapter.(CloudProjectLister)
	if !ok {
		return nil, cloudRefusal(CloudCodeNotOffered, "the cloud's sign-in has no places to pick from")
	}
	return lister.SignInProjects(ctx, start, redirectUrl)
}

// This device's sidecar.
func (self *Sidecar) cloudWizardSidecarId() (Id, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return Id{}, ErrSidecarNoIdentity
	}
	return identity.SidecarId, nil
}

// The anchor, the authority's head and, where a store is designated, its holder.
func (self *Sidecar) cloudInviteAnchor() (*CloudInviteAnchor, error) {
	anchor, err := self.LogAnchor()
	if err != nil {
		return nil, err
	}
	authority := self.authority()
	if authority == nil || authority.Pin() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	result := &CloudInviteAnchor{GenesisSha256: anchor.GenesisSha256, Head: authority.Pin()}
	if holder, held, err := self.cloudStoreHolder(); err == nil && held {
		result.HolderSidecarId = &holder
	}
	return result, nil
}

// Whether the installed authority admits the sidecar. A revoked one keeps its row there, and is admitted no more.
func (self *Sidecar) cloudAdmitted(sidecarId Id) bool {
	authority := self.authority()
	if authority == nil {
		return false
	}
	admission := authority.Admission(sidecarId)
	return admission != nil && admission.Row != nil && admission.Row.GetRevokedAt() == 0
}

// The store indexer of the newest verified state.
func (self *Sidecar) cloudStoreHolder() (Id, bool, error) {
	state, err := self.verifiedConfigState()
	if err != nil {
		return Id{}, false, err
	}
	indexer, ok := state.StoreIndexer()
	if !ok {
		return Id{}, false, nil
	}
	return indexer.SidecarId, true, nil
}

// See cloudWizardNetwork. The newest verified state's word.
func (self *Sidecar) cloudKeepsStore(sidecarId Id) (bool, error) {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false, err
	}
	return state.keepsStore(sidecarId), nil
}

// Designates the VM's sidecar at network scope for the record's services, as the person confirmed the create.
func (self *Sidecar) cloudDesignate(ctx context.Context, record *CloudStackRecord) error {
	if record.SidecarId == nil {
		return fmt.Errorf("%w: no sidecar to designate", ErrCloud)
	}
	services := []protocol.IndexerService{}
	for _, name := range record.Services {
		service, ok := cloudIndexerServices[name]
		if !ok {
			return cloudRefusal(CloudCodeInvalid, "no such indexer service")
		}
		services = append(services, service)
	}
	designation := &IndexerDesignation{
		SidecarId: *record.SidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Services: services, Store: record.Store,
	}
	return self.DesignateIndexerSidecar(ctx, designation, SidecarActConfirmed, nil)
}

// What a host gives NewCloudWizardOn. Without an explicit minter the wizard uses the enrolled device's
// authority for an ordinary VM. A tagged network indexer requires an explicit CloudIndexerInviteMinter.
type CloudWizardHostArgs struct {
	Adapters map[string]CloudAdapter
	Minter   CloudInviteMinter
	Hardware CloudSigningKeyStore
}

// The network's wizard on this Sidecar: stack records in the member's vault, keys and credentials in the core keychain
// namespace, the cloud settings of the Sidecar's.
func (self *Sidecar) NewCloudWizardOn(host *CloudWizardHostArgs) (*CloudWizard, error) {
	enrollment := self.cloudRevokeEnrollment()
	wizard, err := self.newEnrolledCloudWizard(host)
	if err == nil && host != nil && host.Adapters != nil {
		self.installCloudRevokeHost(wizard, enrollment, false)
	}
	return wizard, err
}

// Opens the enrolled services with the host's key store. No cloud call or sign-in is made here.
func (self *Sidecar) newEnrolledCloudWizard(host *CloudWizardHostArgs) (*CloudWizard, error) {
	if host == nil {
		host = &CloudWizardHostArgs{}
	}
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	settings := self.settings.Cloud
	selfId := func() (Id, error) {
		return self.cloudWizardSidecarId()
	}
	authority := func() (MemberHarnessConfigAuthority, error) {
		state, err := self.verifiedConfigState()
		if err != nil {
			return nil, err
		}
		return NewMemberHarnessConfigAuthority(state)
	}
	vault := func(repoId Id) MemberHarnessConfigVault {
		client := self.EvsClient()
		if client == nil {
			return nil
		}
		return client.Repo(repoId)
	}
	alarm := func(alarm *RecordAlarm) {
		logId := alarm.LogId
		self.emitEvent(SidecarEvent{Kind: SidecarEventRecordAlarm, RepoId: &logId, SidecarId: alarm.SidecarId, RecordAlarm: alarm.Reason})
	}
	stacks, err := NewCloudVaultStackStore(&CloudVaultStackStoreArgs{Self: selfId, Authority: authority, Vault: vault, Alarm: alarm, Settings: settings})
	if err != nil {
		return nil, err
	}
	enclaveFiles, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{Self: selfId, Authority: authority, Vault: vault, Alarm: alarm, Settings: self.settings.Enclave})
	if err != nil {
		return nil, err
	}
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: secrets, Hardware: host.Hardware, Now: self.clock.Now, Settings: settings})
	if err != nil {
		return nil, err
	}
	enclaves, err := self.newCloudEnclaveProvider(settings)
	if err != nil {
		return nil, err
	}
	minter := host.Minter
	if minter == nil {
		minter = &cloudDeviceInviteMinter{sidecar: self}
	}
	clock := self.clock
	if settings != nil && settings.wizardClock != nil {
		clock = settings.wizardClock
	}
	return NewCloudWizard(&CloudWizardArgs{
		Sidecar: self, Adapters: host.Adapters, Stacks: stacks, Keyring: keyring, Credentials: NewCloudCredentialStore(secrets),
		Minter: minter, Enclaves: enclaves, EnclaveFiles: enclaveFiles, Clock: clock, Settings: settings,
	})
}

// The wizard's enclave provider on this Sidecar (cloud_enclave.go): its own enclave verifier, an admitter over its
// newest verified state that mints no auth key (a cloud enclave enrolls with its invite), and the policy the verifier
// reads. Nil where this Sidecar has no verifier, so its wizard verifies no enclave's evidence and admits none.
func (self *Sidecar) newCloudEnclaveProvider(settings *CloudSettings) (*CloudEnclaveProvider, error) {
	verifier, err := self.EnclaveVerifier()
	if errors.Is(err, ErrComputeComponentUnavailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{Sidecar: self, State: self.verifiedConfigState, Settings: self.settings.Enclave})
	if err != nil {
		return nil, err
	}
	policy := func() (*ComputePolicy, error) {
		gate, err := self.ComputePolicyGate()
		if err != nil {
			return nil, err
		}
		return gate.PolicyCurrent()
	}
	var enclaveSettings *CloudEnclaveSettings
	if settings != nil {
		enclaveSettings = settings.Enclave
	}
	return NewCloudEnclaveProvider(&CloudEnclaveProviderArgs{
		Sidecar: self, Verifier: verifier, Admitter: admitter, Policy: policy, Settings: enclaveSettings, Clock: self.clock,
	})
}
