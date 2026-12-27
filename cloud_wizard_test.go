//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The wizard's engine over a fake network and a fake cloud (STORAGE-814 T65): create's steps and their resume, the
// invite's single use and lapse, the boot line's refusals, delete's order, share's refusal, the sign-in's kept
// credential and the plan's offers. The stack records live in a member vault fake, as enclaves/<id>.json's tests keep
// theirs. Nothing sleeps: the console's wait advances a fake clock.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The fake network's anchor: genesis bytes 1 to 32 and head 7.
func testCloudInviteAnchor() *CloudInviteAnchor {
	chain := sha256.Sum256([]byte("the head this device stands at"))
	return &CloudInviteAnchor{GenesisSha256: countingBytes(1, sha256.Size), Head: &bridge.AuthPin{Version: 7, Chain: chain[:]}}
}

// The network the wizard reads: this device, the VM's verified identity, admissions, designations and the store holder.
type testCloudNetwork struct {
	stateLock  sync.Mutex
	selfId     Id
	holder     *Id
	admitted   map[Id]bool
	approvals  map[Id]Id
	designated []Id
	// a call's error, given once, by its name
	failOnce map[string]error
	// what the console's boot line must name, and the error its identity check answers
	identityErr error
	// the person's answer to an act, as a browser asks them; nil for an app, which has asked before
	confirms func(act *cloudAct) error
	// the devices' files can move into the store of a computer in the cloud
	takesStore bool
}

// A network with this device and nothing admitted.
func newTestCloudNetwork() *testCloudNetwork {
	return &testCloudNetwork{selfId: testConfigId("this device"), admitted: map[Id]bool{}, approvals: map[Id]Id{}, failOnce: map[string]error{}}
}

// The error once given for name, nil after.
func (self *testCloudNetwork) fail(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.failOnce[name]
	delete(self.failOnce, name)
	return err
}

// This device.
func (self *testCloudNetwork) cloudWizardSidecarId() (Id, error) {
	return self.selfId, nil
}

// The fixed anchor, with the holder where one is set.
func (self *testCloudNetwork) cloudInviteAnchor() (*CloudInviteAnchor, error) {
	anchor := testCloudInviteAnchor()
	anchor.HolderSidecarId = self.holder
	return anchor, nil
}

// The boot line's sidecar as a verified first generation, unless the test refuses it.
func (self *testCloudNetwork) cloudBootIdentity(ctx context.Context, output []byte, maxByteCount int64) (*SidecarIdentityBinding, error) {
	if err := self.fail("identity"); err != nil {
		return nil, err
	}
	if self.identityErr != nil {
		return nil, self.identityErr
	}
	observed, found, err := ParseCloudBootConsole(output, maxByteCount)
	if err != nil || !found {
		return nil, err
	}
	return &SidecarIdentityBinding{SidecarId: observed.SidecarId, Generation: 1}, nil
}

// One approval per sidecar.
func (self *testCloudNetwork) OpenCloudIndexerAdmission(ctx context.Context, serialId Id, serialNumber string) (Id, error) {
	if err := self.fail("admission"); err != nil {
		return Id{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	approvalId, ok := self.approvals[serialId]
	if !ok {
		approvalId = NewId()
		self.approvals[serialId] = approvalId
	}
	return approvalId, nil
}

// Whether the test admitted the sidecar.
func (self *testCloudNetwork) cloudAdmitted(sidecarId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.admitted[sidecarId]
}

// Records the designation.
func (self *testCloudNetwork) cloudDesignate(ctx context.Context, record *CloudStackRecord) error {
	if err := self.fail("designate"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.designated = append(self.designated, *record.SidecarId)
	return nil
}

// The holder the test set.
func (self *testCloudNetwork) cloudStoreHolder() (Id, bool, error) {
	if self.holder == nil {
		return Id{}, false, nil
	}
	return *self.holder, true, nil
}

// As the test says.
func (self *testCloudNetwork) cloudTakesStore() bool {
	return self.takesStore
}

// Asks nobody unless the test asks in the person's place.
func (self *testCloudNetwork) cloudConfirms() bool {
	return self.confirms != nil
}

// The test's answer.
func (self *testCloudNetwork) cloudConfirm(ctx context.Context, act *cloudAct) error {
	if self.confirms == nil {
		return nil
	}
	return self.confirms(act)
}

// The fake VM's safety number where a test sets none.
var testCloudBootSafety = strings.Repeat("0123456789", 6)

// A boot line for sidecarId with a fixed safety number.
func testCloudBootLine(sidecarId Id) string {
	return testCloudBootLineWith(sidecarId, testCloudBootSafety)
}

// A boot line for sidecarId and safety.
func testCloudBootLineWith(sidecarId Id, safety string) string {
	return fmt.Sprintf("ur-cloud-v1 boot sidecar_id=%x safety=%s\n", sidecarId[:], safety)
}

// One stack in the fake cloud.
type testCloudStack struct {
	resources *CloudStackResources
	invite    string
	console   []byte
	state     string
	// the data disk as the cloud describes it, nil once deleted
	disk *CloudDataDisk
}

// A cloud in memory: its stacks, every call by name, and the errors given once. A created VM writes its boot line at
// once unless silent is set, and after it what enclaveConsole answers for the create, as an enclave's evidence lines.
type testCloudAdapter struct {
	stateLock sync.Mutex
	cloud     string
	// where a stack goes, "synthetic-project" by default
	account  string
	stacks   map[Id]*testCloudStack
	calls    []string
	failOnce map[string]error
	// CreateStack makes the stack, then answers this error, as a lost answer would
	loseCreateAnswer error
	silent           bool
	vmSidecarId      Id
	vmSafety         string
	replaced         []string
	identities       []*CloudDeviceIdentity
	// an enclave's console lines after its boot line, from the B and nonce its metadata holds; nil writes none
	enclaveConsole func(args *CloudCreateArgs) []byte
	// what each created stack's metadata held beside its invite
	created []*CloudCreateArgs
	// the create finds the data disk there, and so names none that it made
	diskFound bool
	// changes what the cloud says of a data disk, before the VM is gone and after
	diskEdit func(disk *CloudDataDisk, isVmGone bool)
	// what the test took from the build, by kind (MissingToMake)
	missing map[string]string
}

// A cloud named cloud.
func newTestCloudAdapter(cloud string) *testCloudAdapter {
	return &testCloudAdapter{cloud: cloud, stacks: map[Id]*testCloudStack{}, failOnce: map[string]error{}, vmSidecarId: testConfigId("the cloud VM's sidecar")}
}

// Records the call and answers its error given once.
func (self *testCloudAdapter) call(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, name)
	err := self.failOnce[name]
	delete(self.failOnce, name)
	return err
}

// How many times name was called.
func (self *testCloudAdapter) count(name string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, call := range self.calls {
		if call == name {
			count += 1
		}
	}
	return count
}

// The cloud's name.
func (self *testCloudAdapter) Cloud() string {
	return self.cloud
}

// What the test took from this build, by kind: nothing by default.
func (self *testCloudAdapter) MissingToMake(kind string) string {
	return self.missing[kind]
}

// The settings' machine type, and a price from the catalog.
func (self *testCloudAdapter) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	if err := self.call("plan"); err != nil {
		return nil, err
	}
	machineType := DefaultCloudSettings().Clouds[self.cloud].ShapeMachineTypes[args.Shape]
	return &CloudPlan{
		Cloud: args.Cloud, Kind: args.Kind, Shape: args.Shape, Region: args.Region, MachineType: machineType, DataDiskGiB: args.DataDiskGiB,
		Price: &CloudPrice{VmNanoUsdPerHour: 70_000_000, DiskNanoUsdPerHour: 1_000_000, Source: CloudPriceSourceCatalog},
	}, nil
}

// The names that CreateStack takes.
func (self *testCloudAdapter) PlanStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	if err := self.call("plan_stack"); err != nil {
		return nil, err
	}
	return self.names(args), nil
}

func (self *testCloudAdapter) names(args *CloudCreateArgs) *CloudStackResources {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.account
	if account == "" {
		account = "synthetic-project"
	}
	return &CloudStackResources{
		StackId: args.StackId, Cloud: self.cloud, Account: account, Region: args.Plan.Region,
		Names: map[string]string{"instance": "ur-" + args.StackId.String(), "disk": "ur-" + args.StackId.String() + "-data"},
	}
}

// Makes the stack with the invite in its metadata.
func (self *testCloudAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	if err := self.call("create"); err != nil {
		return nil, err
	}
	resources := self.names(args)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack := &testCloudStack{resources: resources, invite: args.Invite, state: "running", disk: &CloudDataDisk{
		Id: "disk of " + args.StackId.String(), IsLabelled: true, IsMadeEmpty: true, IsOnVm: true, AttachedAt: time.UnixMilli(1_700_000_000_000),
	}}
	if !self.silent {
		safety := self.vmSafety
		if safety == "" {
			safety = testCloudBootSafety
		}
		stack.console = []byte("[    0.000000] Linux version\r\n" + testCloudBootLineWith(self.vmSidecarId, safety))
		if self.enclaveConsole != nil {
			stack.console = append(stack.console, self.enclaveConsole(args)...)
		}
	}
	self.created = append(self.created, &CloudCreateArgs{StackId: args.StackId, Bootstrap: bytes.Clone(args.Bootstrap), Nonce: bytes.Clone(args.Nonce)})
	self.stacks[args.StackId] = stack
	if args.Identity != nil {
		self.identities = append(self.identities, args.Identity)
	}
	if err := self.loseCreateAnswer; err != nil {
		self.loseCreateAnswer = nil
		return nil, err
	}
	// the stack found later names no disk as made
	made := cloneCloudStackRecord(&CloudStackRecord{Resources: resources}).Resources
	if !self.diskFound && cloudEnclaveKind(args.Plan.Kind) {
		made.Names[CloudNameMadeDisk] = stack.disk.Id
	}
	return made, nil
}

// The stack by its label.
func (self *testCloudAdapter) FindStack(ctx context.Context, stackId Id) (*CloudStackResources, error) {
	if err := self.call("find"); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stack, ok := self.stacks[stackId]; ok {
		return stack.resources, nil
	}
	return nil, nil
}

// The VM's console.
func (self *testCloudAdapter) ReadConsole(ctx context.Context, stack *CloudStackResources, maxByteCount int64) ([]byte, error) {
	if err := self.call("console"); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found, ok := self.stacks[stack.StackId]
	if !ok {
		return nil, cloudRefusal(CloudCodeUnknownStack, "no such VM")
	}
	return bytes.Clone(found.console), nil
}

// The VM's state set to state.
func (self *testCloudAdapter) set(stack *CloudStackResources, name string, state string) error {
	if err := self.call(name); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found, ok := self.stacks[stack.StackId]
	if !ok {
		return cloudRefusal(CloudCodeUnknownStack, "no such VM")
	}
	found.state = state
	return nil
}

// Starts the VM.
func (self *testCloudAdapter) Start(ctx context.Context, stack *CloudStackResources) error {
	return self.set(stack, "start", "running")
}

// Stops the VM.
func (self *testCloudAdapter) Stop(ctx context.Context, stack *CloudStackResources) error {
	return self.set(stack, "stop", "stopped")
}

// Resizes the VM.
func (self *testCloudAdapter) Resize(ctx context.Context, stack *CloudStackResources, machineType string, dataDiskGiB int64) error {
	return self.set(stack, "resize", "stopped")
}

// Deletes the VM and disk.
func (self *testCloudAdapter) Delete(ctx context.Context, stack *CloudStackResources) error {
	if err := self.call("delete"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.stacks, stack.StackId)
	return nil
}

// Deletes the VM alone, its disk kept: the stack stands with no console.
func (self *testCloudAdapter) DeleteVm(ctx context.Context, stack *CloudStackResources) error {
	if err := self.call("delete_vm"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if found, ok := self.stacks[stack.StackId]; ok {
		found.console, found.state = nil, "gone"
		if found.disk != nil {
			found.disk.IsOnVm, found.disk.WasDetached = false, true
		}
	}
	return nil
}

// What the cloud says of the stack's data disk, as diskEdit has it.
func (self *testCloudAdapter) DataDisk(ctx context.Context, stack *CloudStackResources) (*CloudDataDisk, error) {
	if err := self.call("disk"); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found, ok := self.stacks[stack.StackId]
	if !ok || found.disk == nil {
		return nil, nil
	}
	disk := *found.disk
	if self.diskEdit != nil {
		self.diskEdit(&disk, found.state == "gone")
	}
	return &disk, nil
}

// Deletes the data disk alone.
func (self *testCloudAdapter) DeleteDataDisk(ctx context.Context, stack *CloudStackResources, diskId string) error {
	if err := self.call("delete_disk"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found, ok := self.stacks[stack.StackId]
	if !ok || found.disk == nil || found.disk.Id != diskId || found.disk.IsOnVm {
		return cloudRefusal(CloudCodeConflict, "another disk, or one in use")
	}
	found.disk = nil
	return nil
}

// Adds an identity.
func (self *testCloudAdapter) AddIdentity(ctx context.Context, stack *CloudStackResources, identity *CloudDeviceIdentity) error {
	return self.call("add_identity")
}

// Removes an identity.
func (self *testCloudAdapter) RemoveIdentity(ctx context.Context, stack *CloudStackResources, certificateSha256 string) error {
	return self.call("remove_identity")
}

// The VM's state.
func (self *testCloudAdapter) Status(ctx context.Context, stack *CloudStackResources) (*CloudVmStatus, error) {
	if err := self.call("status"); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found, ok := self.stacks[stack.StackId]
	if !ok {
		return &CloudVmStatus{State: "gone"}, nil
	}
	return &CloudVmStatus{State: found.state}, nil
}

// An adapter that can replace the invite.
type testCloudReplacingAdapter struct {
	*testCloudAdapter
}

// Replaces the VM's invite.
func (self *testCloudReplacingAdapter) ReplaceInvite(ctx context.Context, stack *CloudStackResources, invite string) error {
	if err := self.call("replace_invite"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.replaced = append(self.replaced, invite)
	self.stacks[stack.StackId].invite = invite
	return nil
}

// Begins a sign-in whose answer is "approved".
func (self *testCloudAdapter) BeginSignIn(ctx context.Context, args *CloudSignInBeginArgs) (*CloudSignInStart, error) {
	start := &CloudSignInStart{Url: "https://accounts.example/sign-in"}
	start.SetAdapterState("synthetic verifier")
	return start, nil
}

// The credential for an "approved" answer.
func (self *testCloudAdapter) EndSignIn(ctx context.Context, start *CloudSignInStart, answer string) (*CloudCredential, error) {
	if answer != "approved" || start.AdapterState() != "synthetic verifier" {
		return nil, cloudRefusal(CloudCodeSignIn, "the sign-in was refused")
	}
	return &CloudCredential{Cloud: self.cloud, StackId: start.StackId(), Account: "synthetic-project", Identifiers: map[string]string{"pool": "ur-pool"}}, nil
}

// Mints synthetic bearer keys, counting them, with an error given once.
type testCloudMinter struct {
	stateLock sync.Mutex
	lifetimes []time.Duration
	failOnce  error
}

// One key per call: a synthetic bearer of the format, never pre-approved.
func (self *testCloudMinter) MintCloudInvite(ctx context.Context, lifetime time.Duration) (*AuthKey, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.failOnce; err != nil {
		self.failOnce = nil
		return nil, err
	}
	self.lifetimes = append(self.lifetimes, lifetime)
	id := bytes.Repeat([]byte{byte(len(self.lifetimes))}, authKeyIdByteCount)
	secret := bytes.Repeat([]byte{byte(0x80 + len(self.lifetimes))}, authKeySecretByteCount)
	return ParseAuthKey(authKeyPrefix+authKeyEncoding.EncodeToString(id)+"-"+authKeyEncoding.EncodeToString(secret), nil)
}

// How many keys were minted.
func (self *testCloudMinter) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.lifetimes)
}

// A fake clock the console's wait advances.
type testCloudClock struct {
	stateLock sync.Mutex
	now       time.Time
}

// The clock's time.
func (self *testCloudClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// Moves the clock on by delay, as a wait would.
func (self *testCloudClock) Wait(ctx context.Context, delay time.Duration) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(delay)
	return ctx.Err()
}

// A wizard over the fakes: this device the enclave world's phone, its records in the member's vault fake.
type testCloudWizardWorld struct {
	store    *testEnclaveStoreWorld
	network  *testCloudNetwork
	adapter  *testCloudAdapter
	minter   *testCloudMinter
	clock    *testCloudClock
	secrets  SidecarSecrets
	wizard   *CloudWizard
	settings *CloudSettings
}

// The world, its adapter's cloud gcp.
func newTestCloudWizardWorld(t *testing.T) *testCloudWizardWorld {
	t.Helper()
	world := &testCloudWizardWorld{
		store:    newTestEnclaveStoreWorld(),
		network:  newTestCloudNetwork(),
		adapter:  newTestCloudAdapter(CloudGcp),
		minter:   &testCloudMinter{},
		clock:    &testCloudClock{now: time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)},
		secrets:  newGkmTestSecrets(),
		settings: DefaultCloudSettings(),
	}
	world.network.selfId = world.store.phone
	world.store.vault.writer = world.store.phone
	world.rebuild(t, world.adapter)
	return world
}

// The wizard again over adapter, as a restarted device would build it: nothing in memory survives.
func (self *testCloudWizardWorld) rebuild(t *testing.T, adapter CloudAdapter) {
	t.Helper()
	stacks, err := NewCloudVaultStackStore(&CloudVaultStackStoreArgs{
		Self:      func() (Id, error) { return self.store.phone, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return self.store.authority, nil },
		Vault: func(repoId Id) MemberHarnessConfigVault {
			if repoId != self.store.vaultId {
				return nil
			}
			return self.store.vault
		},
		Settings: self.settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: self.secrets, Now: self.clock.Now, Settings: self.settings})
	if err != nil {
		t.Fatal(err)
	}
	wizard, err := newCloudWizard(&CloudWizardArgs{
		Adapters: map[string]CloudAdapter{CloudGcp: adapter}, Stacks: stacks, Keyring: keyring,
		Credentials: NewCloudCredentialStore(self.secrets), Minter: self.minter, Now: self.clock.Now, Wait: self.clock.Wait,
		Settings: self.settings,
	}, self.network)
	if err != nil {
		t.Fatal(err)
	}
	self.wizard = wizard
}

// The world's wizard as in a build whose release has the enclaves' images and their check, until the next rebuild.
func (self *testCloudWizardWorld) releaseEnclaves() {
	self.wizard.enclaveMissing = func(cloud string) string { return "" }
}

// A plain indexer's create on gcp.
func testCloudCreateParams() *CloudCreateParams {
	return &CloudCreateParams{Plan: CloudPlanArgs{Cloud: CloudGcp, Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-central1"}}
}

// The stack's record as the vault holds it.
func (self *testCloudWizardWorld) record(t *testing.T, stackId Id) *CloudStackRecord {
	t.Helper()
	read, err := self.wizard.args.Stacks.Read(t.Context(), stackId)
	if err != nil {
		t.Fatal(err)
	}
	return read.Record
}

// The only stack the vault holds.
func (self *testCloudWizardWorld) onlyStackId(t *testing.T) Id {
	t.Helper()
	ids := []Id{}
	for path := range self.store.vault.paths {
		hexId, found := strings.CutPrefix(path, cloudStackDirectory)
		if !found {
			continue
		}
		id, err := ParseId(strings.TrimSuffix(hexId, ".json"))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if len(ids) != 1 {
		t.Fatalf("%d stacks", len(ids))
	}
	return ids[0]
}

// Create, rerun after each step's failure, resumes after the last step done: one stack made, one designation, the
// first invite and at most one replacement, and the record at designate.
func TestCloudCreateResumesAtEveryStep(t *testing.T) {
	transient := errors.New("a synthetic transient failure")
	for _, c := range []struct {
		step   string
		inject func(world *testCloudWizardWorld)
	}{
		{step: CloudStepInvite, inject: func(world *testCloudWizardWorld) { world.minter.failOnce = transient }},
		{step: CloudStepCreate, inject: func(world *testCloudWizardWorld) { world.adapter.loseCreateAnswer = transient }},
		{step: CloudStepBoot, inject: func(world *testCloudWizardWorld) {
			world.adapter.failOnce["console"] = cloudRefusal(CloudCodeAccessRemoved, "synthetic")
		}},
		{step: CloudStepEnroll, inject: func(world *testCloudWizardWorld) { world.network.failOnce["identity"] = transient }},
		{step: CloudStepAdmit, inject: func(world *testCloudWizardWorld) { world.network.failOnce["admission"] = transient }},
		{step: CloudStepDesignate, inject: func(world *testCloudWizardWorld) { world.network.failOnce["designate"] = transient }},
	} {
		world := newTestCloudWizardWorld(t)
		c.inject(world)
		result, err := world.wizard.Create(t.Context(), testCloudCreateParams())
		if err == nil && c.step != CloudStepDesignate {
			// a step past admission fails only once the person admitted the VM
			if result.Pending != "admission" {
				t.Fatalf("%s: no failure and nothing pending: %+v", c.step, result)
			}
		}
		stackId := world.onlyStackId(t)
		// the restarted device keeps nothing of the run
		world.rebuild(t, world.adapter)
		for range 3 {
			result, err = world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId})
			if err != nil {
				continue
			}
			if result.Pending == "admission" {
				world.network.admitted[world.adapter.vmSidecarId] = true
			}
			if result.Record.Step == CloudStepDesignate {
				break
			}
		}
		if err != nil || result.Record.Step != CloudStepDesignate {
			t.Fatalf("%s: the resumed create ended at %+v, %v", c.step, result, err)
		}
		if world.adapter.count("create") != 1 {
			t.Errorf("%s: %d stacks made", c.step, world.adapter.count("create"))
		}
		if world.minter.count() < 1 || 2 < world.minter.count() {
			t.Errorf("%s: %d invites", c.step, world.minter.count())
		}
		if len(world.network.designated) != 1 || world.network.designated[0] != world.adapter.vmSidecarId {
			t.Errorf("%s: designated %v", c.step, world.network.designated)
		}
		record := world.record(t, stackId)
		if record.SidecarId == nil || *record.SidecarId != world.adapter.vmSidecarId || record.Resources == nil ||
			len(record.Devices) != 1 || record.Devices[0].SidecarId != world.store.phone || record.CreatorSidecarId != world.store.phone {
			t.Errorf("%s: record %+v", c.step, record)
		}
	}
}

// Another device does not resume a create it did not begin (QD-1669), and a stack the vault does not hold is unknown.
func TestCloudCreateResumesOnlyOnItsDevice(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.adapter.silent = true
	world.settings.ConsoleWaitTimeout = time.Minute
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeEnroll {
		t.Fatalf("a silent VM: %v", err)
	}
	stackId := world.onlyStackId(t)
	world.network.selfId = world.store.laptop
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("another device resumed: %v", err)
	}
	other := NewId()
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &other}); CloudErrorCode(err) != CloudCodeUnknownStack {
		t.Fatalf("an unknown stack: %v", err)
	}
}

// The invite is one bearer key of 15 minutes, never pre-approved, its bundle the anchor and holder alone; it lapses into
// one replacement where the adapter can replace it, then CLOUD_ENROLL; an adapter that cannot answers CLOUD_ENROLL at
// the first lapse.
func TestCloudInviteSingleUseAndExpiry(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	holder := testConfigId("the store's holder")
	world.network.holder = &holder
	replacing := &testCloudReplacingAdapter{testCloudAdapter: world.adapter}
	world.adapter.silent = true
	world.rebuild(t, replacing)
	_, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if CloudErrorCode(err) != CloudCodeEnroll {
		t.Fatalf("a VM that never boots: %v", err)
	}
	if world.minter.count() != 2 || len(world.adapter.replaced) != 1 || world.adapter.count("replace_invite") != 1 {
		t.Fatalf("%d invites, %d replaced", world.minter.count(), len(world.adapter.replaced))
	}
	for _, lifetime := range world.minter.lifetimes {
		if lifetime != 15*time.Minute {
			t.Errorf("an invite of %s", lifetime)
		}
	}
	stackId := world.onlyStackId(t)
	invite := world.adapter.stacks[stackId].invite
	bearer, fragment, found := strings.Cut(invite, "#")
	if !found || !strings.HasPrefix(bearer, authKeyPrefix) {
		t.Fatal("the invite is not a bearer and a bundle")
	}
	if _, err := ParseAuthKey(bearer, nil); err != nil {
		t.Fatal(err)
	}
	// the cloud's VM reads the bundle; ParseAuthKey refuses it whole, since it admits nothing
	if _, err := ParseAuthKey(invite, nil); !errors.Is(err, ErrAuthKeyMalformed) {
		t.Fatalf("a pre-approved reading of the invite: %v", err)
	}
	encoded, err := base64.RawURLEncoding.DecodeString(fragment)
	if err != nil {
		t.Fatal(err)
	}
	bundle := &protocol.AuthKeyBundle{}
	if err := proto.Unmarshal(encoded, bundle); err != nil {
		t.Fatal(err)
	}
	anchor := testCloudInviteAnchor()
	if bundle.GetVersion() != 1 || !bytes.Equal(bundle.GetGenesisSha256(), anchor.GenesisSha256) ||
		bundle.GetHead().GetVersion() != 7 || !bytes.Equal(bundle.GetHead().GetChain(), anchor.Head.GetChain()) ||
		!bytes.Equal(bundle.GetHolderSidecarId(), holder.Bytes()) || len(bundle.GetDelegationId()) != 0 ||
		len(bundle.GetDelegationSigningSeed()) != 0 || len(bundle.GetDelegationReaderSeed()) != 0 || len(bundle.GetTagIds()) != 0 {
		t.Fatalf("the bundle holds %+v", bundle)
	}
	record := world.record(t, stackId)
	if record.InviteCount != 2 || record.Step != CloudStepCreate {
		t.Fatalf("the record after the lapse: %+v", record)
	}

	// an adapter that cannot replace the invite stops at the first lapse
	world = newTestCloudWizardWorld(t)
	world.adapter.silent = true
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeEnroll {
		t.Fatalf("no replacement: %v", err)
	}
	if world.minter.count() != 1 {
		t.Fatalf("%d invites", world.minter.count())
	}
	// and a third invite is never minted for the stack
	stackId = world.onlyStackId(t)
	record = world.record(t, stackId)
	if record.InviteCount != 1 {
		t.Fatalf("%d invites counted", record.InviteCount)
	}
}

// A boot line that does not match the network's identity, or two different boot lines, are refused CLOUD_CONSOLE, and
// the VM is not admitted.
func TestCloudCreateRefusesAMismatchedBootLine(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.network.identityErr = errCloudBootIdentity
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeConsole {
		t.Fatalf("a mismatched identity: %v", err)
	}
	if len(world.network.approvals) != 0 {
		t.Fatal("a mismatched VM's admission was opened")
	}

	world = newTestCloudWizardWorld(t)
	world.adapter.silent = true
	world.settings.ConsoleWaitTimeout = time.Minute
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeEnroll {
		t.Fatalf("a silent VM: %v", err)
	}
	stackId := world.onlyStackId(t)
	world.adapter.stacks[stackId].console = []byte(testCloudBootLine(world.adapter.vmSidecarId) + testCloudBootLine(testConfigId("another VM")))
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); CloudErrorCode(err) != CloudCodeConsole {
		t.Fatalf("two boot lines: %v", err)
	}
	if len(world.network.approvals) != 0 {
		t.Fatal("a VM of two boot lines was admitted")
	}
}

// No invite or VM without the provider that will check its evidence: nothing is begun, and where the rule that says so
// (canMake) let one through, create still stops before the invite.
func TestCloudCreateRefusesUnverifiedEnclaveEvidence(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	params := testCloudCreateParams()
	params.Plan.Kind = CloudKindAgentsEnclave
	if _, err := world.wizard.Create(t.Context(), params); CloudErrorCode(err) != CloudCodeNotReleased {
		t.Fatalf("an enclave's create with nothing that checks it: %v", err)
	}
	if stacks, err := world.wizard.Stacks(t.Context()); err != nil || len(stacks) != 0 || world.adapter.count("plan") != 0 {
		t.Fatalf("the refused create left %d records: %v", len(stacks), err)
	}
	world.releaseEnclaves()
	if _, err := world.wizard.Create(t.Context(), params); CloudErrorCode(err) != CloudCodeEvidence {
		t.Fatalf("an enclave's create: %v", err)
	}
	if record := world.record(t, world.onlyStackId(t)); record.Step != CloudStepNone || world.adapter.count("create") != 0 || world.minter.count() != 0 || len(world.network.approvals) != 0 {
		t.Fatalf("the enclave's record: %+v", record)
	}
}

// Delete refuses CLOUD_HOLDS_STORE for the store's holder until the person confirms deleting the store, CLOUD_REVOKE_FIRST
// while the VM's sidecar is admitted, and then deletes the VM, this device's key and credential, and the record.
func TestCloudDeleteRefusesStoreHolder(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	result, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if err != nil || result.Pending != "admission" {
		t.Fatalf("create: %+v, %v", result, err)
	}
	world.network.admitted[world.adapter.vmSidecarId] = true
	stackId := result.Record.StackId
	if result, err = world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); err != nil || result.Record.Step != CloudStepDesignate {
		t.Fatalf("resume: %+v, %v", result, err)
	}
	if err := world.wizard.args.Credentials.Put(&CloudCredential{Cloud: CloudGcp, StackId: stackId, Account: "synthetic-project"}); err != nil {
		t.Fatal(err)
	}
	vmId := world.adapter.vmSidecarId
	world.network.holder = &vmId
	if err := world.wizard.Delete(t.Context(), stackId, false); CloudErrorCode(err) != CloudCodeHoldsStore {
		t.Fatalf("the holder's delete: %v", err)
	}
	if err := world.wizard.Delete(t.Context(), stackId, true); CloudErrorCode(err) != CloudCodeRevokeFirst {
		t.Fatalf("an admitted VM's delete: %v", err)
	}
	if world.adapter.count("delete") != 0 {
		t.Fatal("a refused delete reached the cloud")
	}
	world.network.admitted[vmId] = false
	if err := world.wizard.Delete(t.Context(), stackId, true); err != nil {
		t.Fatal(err)
	}
	if world.adapter.count("delete") != 1 || world.record(t, stackId) != nil {
		t.Fatal("the stack outlived its delete")
	}
	if _, err := world.wizard.args.Keyring.Signer(stackId, false); !errors.Is(err, ErrCloudKeyAbsent) {
		t.Fatalf("the stack's key outlived it: %v", err)
	}
	if credential, err := world.wizard.args.Credentials.Get(stackId); err != nil || credential != nil {
		t.Fatalf("the stack's credential outlived it: %+v, %v", credential, err)
	}
	if err := world.wizard.Delete(t.Context(), stackId, true); CloudErrorCode(err) != CloudCodeUnknownStack {
		t.Fatalf("a second delete: %v", err)
	}
}

// A stack the person removed in the cloud's console leaves the vault once they say so, though the cloud lets this device
// in no more. Without their word, or where the cloud refuses for another reason, it stays; where the cloud still lets
// the device in, their word deletes it there.
func TestCloudDeleteOfAStackRemovedInTheConsole(t *testing.T) {
	accessRemoved := cloudRefusal(CloudCodeAccessRemoved, "removed in the console")
	for _, c := range []struct {
		name    string
		removed bool
		refusal error
		gone    bool
	}{
		{name: "without the person's word", removed: false, refusal: accessRemoved, gone: false},
		{name: "removed in the console", removed: true, refusal: accessRemoved, gone: true},
		{name: "still attached", removed: true, refusal: cloudRefusal(CloudCodeConflict, "in use"), gone: false},
		{name: "still there", removed: true, refusal: nil, gone: true},
	} {
		world := newTestCloudWizardWorld(t)
		result, err := world.wizard.Create(t.Context(), testCloudCreateParams())
		if err != nil {
			t.Fatal(err)
		}
		stackId := result.Record.StackId
		if c.refusal != nil {
			world.adapter.failOnce["delete"] = c.refusal
		}
		remove := world.wizard.Delete
		if c.removed {
			remove = world.wizard.DeleteRemoved
		}
		if err := remove(t.Context(), stackId, false); (err == nil) != c.gone || world.adapter.count("delete") != 1 {
			t.Fatalf("%s: %v after %d deletes", c.name, err, world.adapter.count("delete"))
		}
		if (world.record(t, stackId) == nil) != c.gone {
			t.Fatalf("%s: the record gone is not %v", c.name, c.gone)
		}
	}
}

// The record the vault holds after a whole create names resources, steps and fingerprints, and none of the invite, the
// device's key or a credential.
func TestCloudStackRecordHoldsNoSecret(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	result, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if err != nil {
		t.Fatal(err)
	}
	world.network.admitted[world.adapter.vmSidecarId] = true
	stackId := result.Record.StackId
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); err != nil {
		t.Fatal(err)
	}
	keyName, _ := cloudKeyRecordNames(stackId)
	keyDer, err := world.secrets.Get(keyName)
	if err != nil {
		t.Fatal(err)
	}
	invite := world.adapter.stacks[stackId].invite
	bearer, _, _ := strings.Cut(invite, "#")
	if len(world.store.vault.written) == 0 {
		t.Fatal("nothing written")
	}
	for _, written := range world.store.vault.written {
		if bytes.Contains(written, []byte(bearer)) || bytes.Contains(written, []byte(authKeyPrefix)) ||
			bytes.Contains(written, keyDer) || bytes.Contains(written, []byte(base64.StdEncoding.EncodeToString(keyDer))) {
			t.Fatal("a stack record holds a secret")
		}
	}
	record := world.record(t, stackId)
	if len(record.Devices) != 1 || len(record.Devices[0].CertificateSha256) != 64 {
		t.Fatalf("the record's devices: %+v", record.Devices)
	}
	identity, err := world.wizard.args.Keyring.Identity(stackId, world.store.phone, false)
	if err != nil || identity.CertificateSha256 != record.Devices[0].CertificateSha256 ||
		len(world.adapter.identities) != 1 || world.adapter.identities[0].CertificateSha256 != identity.CertificateSha256 {
		t.Fatal("the cloud's identity is not the record's")
	}
}

// Every limit is a field with its default in DefaultCloudSettings, which answers a fresh value each call, and the
// Sidecar's settings carry it.
func TestCloudSettingsDefaultsOnly(t *testing.T) {
	for _, finding := range testComputeSettingsConstantFindings(t, []string{"cloud_settings.go"}) {
		t.Error(finding)
	}
	first, second := DefaultCloudSettings(), DefaultCloudSettings()
	first.Clouds[CloudAws].KindRegions[CloudKindIndexerEnclave][0] = "changed"
	first.Ca.LeafMaxLifetime = time.Hour
	if second.Clouds[CloudAws].KindRegions[CloudKindIndexerEnclave][0] != "us-east-2" || second.Ca.LeafMaxLifetime != 390*24*time.Hour {
		t.Fatal("two defaults share their values")
	}
	if !slices.Equal(second.Clouds[CloudAws].KindRegions[CloudKindAgentsEnclave], []string{"us-east-2", "eu-west-1"}) ||
		second.InviteLifetime != 15*time.Minute || second.TokenLifetime != 900*time.Second {
		t.Fatal("the defaults are not §11.3's")
	}
	if settings := DefaultSidecarSettings(); settings.Cloud == nil || settings.Cloud.Ca == nil {
		t.Fatal("the Sidecar's settings carry no cloud settings")
	}
}

// A plan the cloud does not offer is refused CLOUD_NOT_OFFERED before the adapter is asked: an unknown cloud, AWS's
// enclave outside its two regions, an unknown shape, a disk past its bound.
func TestCloudPlanRefusesWhatIsNotOffered(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	aws := newTestCloudAdapter(CloudAws)
	world.wizard.args.Adapters[CloudAws] = aws
	world.releaseEnclaves()
	for _, args := range []*CloudPlanArgs{
		{Cloud: "azure", Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-central1"},
		{Cloud: CloudAws, Kind: CloudKindIndexerEnclave, Shape: "cpu-2", Region: "us-east-1"},
		{Cloud: CloudGcp, Kind: CloudKindIndexer, Shape: "cpu-64", Region: "us-central1"},
		{Cloud: CloudGcp, Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-central1", DataDiskGiB: 1 << 30},
		{Cloud: CloudGcp, Kind: "gpu", Shape: "cpu-2", Region: "us-central1"},
	} {
		if _, err := world.wizard.Plan(t.Context(), args); CloudErrorCode(err) != CloudCodeNotOffered {
			t.Errorf("%+v: %v", args, err)
		}
	}
	if world.adapter.count("plan") != 0 || aws.count("plan") != 0 {
		t.Fatal("a refused plan reached an adapter")
	}
	plan, err := world.wizard.Plan(t.Context(), &CloudPlanArgs{Cloud: CloudAws, Kind: CloudKindIndexerEnclave, Shape: "cpu-4", Region: "eu-west-1"})
	if err != nil || plan.MachineType != "m6a.xlarge" || plan.DataDiskGiB != 10 || plan.Price == nil {
		t.Fatalf("aws's plan: %+v, %v", plan, err)
	}
	clouds := world.wizard.Clouds()
	if len(clouds) != 2 || clouds[0].Cloud != CloudAws || clouds[1].Cloud != CloudGcp || !clouds[1].SignIn {
		t.Fatalf("the clouds: %+v", clouds)
	}
}

// Share refuses: v1 shares no credential (QD-1670). A sign-in keeps this device's credential for the stack once its
// answer comes back, and one that lapsed, or an unknown one, is refused.
func TestCloudShareRefusedAndSignInKeepsCredential(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	if err := world.wizard.Share(t.Context(), NewId()); CloudErrorCode(err) != CloudCodeNotShared {
		t.Fatalf("share: %v", err)
	}
	created, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if err != nil {
		t.Fatal(err)
	}
	stackId := created.Record.StackId
	start, err := world.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{Cloud: CloudGcp, StackId: stackId})
	if err != nil || start.Url == "" || start.SignInId == (Id{}) {
		t.Fatalf("begin: %+v, %v", start, err)
	}
	credential, err := world.wizard.SignInEnd(t.Context(), start.SignInId, "approved")
	if err != nil || credential.StackId != stackId {
		t.Fatalf("end: %+v, %v", credential, err)
	}
	if kept, err := world.wizard.args.Credentials.Get(stackId); err != nil || kept == nil || kept.Identifiers["pool"] != "ur-pool" {
		t.Fatalf("kept: %+v, %v", kept, err)
	}
	if _, err := world.wizard.SignInEnd(t.Context(), start.SignInId, "approved"); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatalf("a second end: %v", err)
	}
	start, err = world.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{Cloud: CloudGcp, StackId: stackId})
	if err != nil {
		t.Fatal(err)
	}
	world.clock.now = world.clock.now.Add(world.settings.SignInLifetime)
	if _, err := world.wizard.SignInEnd(t.Context(), start.SignInId, "approved"); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatalf("a lapsed sign-in: %v", err)
	}
}

// The stack's CA is the keyring's one per stack, kept across a restart, and two stacks share neither key nor CA.
func TestCloudKeyringOneCaPerStack(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	first, second := NewId(), NewId()
	identity, err := world.wizard.args.Keyring.Identity(first, world.store.phone, true)
	if err != nil {
		t.Fatal(err)
	}
	world.rebuild(t, world.adapter)
	again, err := world.wizard.args.Keyring.Identity(first, world.store.phone, false)
	if err != nil || again.CertificateSha256 != identity.CertificateSha256 {
		t.Fatalf("the CA after a restart: %v", err)
	}
	other, err := world.wizard.args.Keyring.Identity(second, world.store.phone, true)
	if err != nil || other.CertificateSha256 == identity.CertificateSha256 {
		t.Fatalf("two stacks' CAs: %v", err)
	}
	if _, err := world.wizard.args.Keyring.Identity(NewId(), world.store.phone, false); !errors.Is(err, ErrCloudKeyAbsent) {
		t.Fatalf("a stack with no key: %v", err)
	}
}
