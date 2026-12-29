//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The wizard's engine over a fake network and a fake cloud (STORAGE-814 T65): create's steps and their resume, the
// invite's single use and lapse, the boot line's refusals, delete's order, share's refusal, the sign-in's kept
// credential and the plan's offers. The stack records live in a member vault fake, as enclaves/<id>.json's tests keep
// theirs. Nothing sleeps: the console's wait advances a fake clock.

package sidecar

import (
	"bytes"
	"cmp"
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
	// the person's approval lands while the next look for one runs, which then finds nothing left to ask
	approvedMeanwhile bool
	// the enclaves that the network names as its mail computer, and those whose designation a delete ended
	indexers map[Id]bool
	ended    []Id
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
	if self.approvedMeanwhile {
		self.approvedMeanwhile = false
		self.admitted[serialId] = true
		return Id{}, ErrSidecarApprovalAuthority
	}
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

// The test's holder.
func (self *testCloudNetwork) cloudStoreHolder() (Id, bool, error) {
	if self.holder == nil {
		return Id{}, false, nil
	}
	return *self.holder, true, nil
}

// Whether the test made the sidecar the store's holder.
func (self *testCloudNetwork) cloudKeepsStore(sidecarId Id) (bool, error) {
	return self.holder != nil && *self.holder == sidecarId, nil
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
	// what the next console reads answer, one each, nil the console
	consoleErrs []error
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
	// what each restart gave its VM
	restarted []*CloudVmBoot
	// the VMs image updates made, by instance name, beside each stack's first
	nextVms map[string]*testCloudStack
	// the instance that has each stack's data disk
	diskOn map[Id]string
	// whether the person's sign-in for a move is at hand; the move spends it
	signedIn bool
	// the machine type of every plan, in place of the settings' for its shape
	machineType string
}

// A cloud named cloud.
func newTestCloudAdapter(cloud string) *testCloudAdapter {
	return &testCloudAdapter{
		cloud: cloud, stacks: map[Id]*testCloudStack{}, failOnce: map[string]error{}, vmSidecarId: testConfigId("the cloud VM's sidecar"),
		nextVms: map[string]*testCloudStack{}, diskOn: map[Id]string{},
	}
}

// The VM resources name: one an image update made, or the stack's first.
func (self *testCloudAdapter) vmWithLock(resources *CloudStackResources) (*testCloudStack, bool) {
	name := resources.Names["instance"]
	if found, ok := self.nextVms[name]; ok {
		return found, true
	}
	found, ok := self.stacks[resources.StackId]
	if ok && name != "" && found.resources.Names["instance"] != name {
		return nil, false
	}
	return found, ok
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
	machineType := cmp.Or(self.machineType, DefaultCloudSettings().Clouds[self.cloud].ShapeMachineTypes[args.Shape])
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
	stack.console = self.firstConsoleWithLock(args)
	self.diskOn[args.StackId] = resources.Names["instance"]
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

// What a new VM's first boot on args' boot values writes.
func (self *testCloudAdapter) firstConsoleWithLock(args *CloudCreateArgs) []byte {
	if self.silent {
		return nil
	}
	safety := self.vmSafety
	if safety == "" {
		safety = testCloudBootSafety
	}
	console := []byte("[    0.000000] Linux version\r\n" + testCloudBootLineWith(self.vmSidecarId, safety))
	if self.enclaveConsole != nil {
		console = append(console, self.enclaveConsole(args)...)
	}
	return console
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
	if 0 < len(self.consoleErrs) {
		err := self.consoleErrs[0]
		self.consoleErrs = self.consoleErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	found, ok := self.vmWithLock(stack)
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
	found, ok := self.vmWithLock(stack)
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

// Starts the VM on boot as a guest does: its evidence and then its boot line, after what the console held.
func (self *testCloudAdapter) RestartVm(ctx context.Context, stack *CloudStackResources, boot *CloudVmBoot) error {
	if err := self.call("restart"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found, ok := self.vmWithLock(stack)
	if !ok || found.state == "gone" {
		return cloudRefusal(CloudCodeInvalid, "the stack's VM is gone")
	}
	found.invite, found.state = boot.Invite, "running"
	self.restarted = append(self.restarted, &CloudVmBoot{Bootstrap: bytes.Clone(boot.Bootstrap), Nonce: bytes.Clone(boot.Nonce), Invite: boot.Invite})
	if self.silent {
		return nil
	}
	found.console = append(found.console, "[    0.000000] Linux version\r\n"...)
	if self.enclaveConsole != nil {
		found.console = append(found.console, self.enclaveConsole(&CloudCreateArgs{StackId: stack.StackId, Bootstrap: boot.Bootstrap, Nonce: boot.Nonce})...)
	}
	safety := self.vmSafety
	if safety == "" {
		safety = testCloudBootSafety
	}
	found.console = append(found.console, testCloudBootLineWith(self.vmSidecarId, safety)...)
	return nil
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
	delete(self.diskOn, stack.StackId)
	for name, vm := range self.nextVms {
		if vm.resources.StackId == stack.StackId {
			delete(self.nextVms, name)
		}
	}
	return nil
}

// Whether the person's sign-in is at hand.
func (self *testCloudAdapter) MoveReady(stack *CloudStackResources) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.signedIn {
		return cloudRefusal(CloudCodeSignIn, "sign in for the stack")
	}
	return nil
}

// The stack on the VM of incarnation.
func (self *testCloudAdapter) NextVm(stack *CloudStackResources, incarnation uint64) (*CloudStackResources, error) {
	next := cloneCloudStackResources(stack)
	next.Names["instance"] = fmt.Sprintf("ur-%s-%d", stack.StackId, incarnation)
	return next, nil
}

// Makes the next VM, without the data disk.
func (self *testCloudAdapter) MakeNextVm(ctx context.Context, args *CloudNextVmArgs) error {
	if err := self.call("make_next"); err != nil {
		return err
	}
	if err := self.MoveReady(args.Next); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name := args.Next.Names["instance"]
	if found, ok := self.nextVms[name]; ok && found.state != "gone" {
		return nil
	}
	created := &CloudCreateArgs{StackId: args.Next.StackId, Bootstrap: bytes.Clone(args.Boot.Bootstrap), Nonce: bytes.Clone(args.Boot.Nonce)}
	self.nextVms[name] = &testCloudStack{
		resources: cloneCloudStackResources(args.Next), invite: args.Boot.Invite, state: "running", console: self.firstConsoleWithLock(created),
	}
	self.created = append(self.created, created)
	return nil
}

// Stops from's VM and gives next's the data disk.
func (self *testCloudAdapter) MoveDataDisk(ctx context.Context, from *CloudStackResources, next *CloudStackResources) error {
	if err := self.call("move_disk"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	target, ok := self.vmWithLock(next)
	if !ok || target.state == "gone" {
		return cloudRefusal(CloudCodeInvalid, "the next VM is gone")
	}
	name := next.Names["instance"]
	if self.diskOn[next.StackId] == name {
		return nil
	}
	if !self.signedIn {
		return cloudRefusal(CloudCodeSignIn, "sign in for the stack")
	}
	if source, ok := self.vmWithLock(from); ok && source.state != "gone" {
		source.state = "stopped"
	}
	self.diskOn[next.StackId], self.signedIn = name, false
	return nil
}

// The state of the VM resources name, "" for none, and whether it has the data disk.
func (self *testCloudAdapter) vmState(resources *CloudStackResources) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found, ok := self.vmWithLock(resources)
	if !ok {
		return "", false
	}
	return found.state, self.diskOn[resources.StackId] == found.resources.Names["instance"]
}

// The person signs in for a move.
func (self *testCloudAdapter) signIn() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.signedIn = true
}

// Deletes the VM alone, its disk kept: the stack stands with no console.
func (self *testCloudAdapter) DeleteVm(ctx context.Context, stack *CloudStackResources) error {
	if err := self.call("delete_vm"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if found, ok := self.vmWithLock(stack); ok {
		found.console, found.state = nil, "gone"
		if found.disk != nil {
			found.disk.IsOnVm, found.disk.WasDetached = false, true
		}
		if name := found.resources.Names["instance"]; self.diskOn[stack.StackId] == name {
			self.diskOn[stack.StackId] = ""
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
	found, ok := self.vmWithLock(stack)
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
	testStandInsOnly(t)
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
		Adapters: map[string]CloudAdapter{self.adapter.cloud: adapter}, Stacks: stacks, Keyring: keyring,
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

// The person's approval lands while the waiting create looks at it once more: the create goes on to its end in that same
// run, the VM designated once. Where the network admits no VM, the refusal stays and nothing is designated.
func TestCloudCreateGoesOnWhereTheApprovalLandsMeanwhile(t *testing.T) {
	for _, lands := range []bool{true, false} {
		world := newTestCloudWizardWorld(t)
		result, err := world.wizard.Create(t.Context(), testCloudCreateParams())
		if err != nil || result.Pending != "admission" {
			t.Fatalf("the create does not wait for its approval: %+v, %v", result, err)
		}
		stackId := world.onlyStackId(t)
		if lands {
			world.network.approvedMeanwhile = true
		} else {
			world.network.failOnce["admission"] = ErrSidecarApprovalAuthority
		}
		result, err = world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId})
		if lands {
			if err != nil || result.Pending != "" || result.Record.Step != CloudStepDesignate {
				t.Fatalf("the approved create ended at %+v, %v", result, err)
			}
			if len(world.network.designated) != 1 || world.network.designated[0] != world.adapter.vmSidecarId {
				t.Fatalf("designated %v", world.network.designated)
			}
			continue
		}
		if !errors.Is(err, ErrSidecarApprovalAuthority) || len(world.network.designated) != 0 || world.record(t, stackId).Step != CloudStepEvidence {
			t.Fatalf("a VM that nobody admitted: %v, designated %v", err, world.network.designated)
		}
	}
}

// A create the cloud refuses, for a quota say, made no VM and so let no invite lapse: the person resumes it as often as
// it takes, each time with one fresh invite, and the VM made at last still has its one replacement.
func TestCloudCreateResumesAfterEveryRefusalBeforeItsVm(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.rebuild(t, &testCloudReplacingAdapter{testCloudAdapter: world.adapter})
	refused := cloudRefusal(CloudCodeRefused, "a synthetic quota")
	world.adapter.failOnce["create"] = refused
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); CloudErrorCode(err) != CloudCodeRefused {
		t.Fatalf("the refused create: %v", err)
	}
	stackId := world.onlyStackId(t)
	for i := range 3 {
		world.adapter.failOnce["create"] = refused
		if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); CloudErrorCode(err) != CloudCodeRefused {
			t.Fatalf("refusal %d: %v", i+2, err)
		}
		if record := world.record(t, stackId); record.InviteCount != 1 || record.Resources != nil {
			t.Fatalf("the record after refusal %d: %+v", i+2, record)
		}
	}
	// the VM that stands at last never boots: its invite lapses into one replacement, then CLOUD_ENROLL
	world.adapter.silent = true
	if _, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId}); CloudErrorCode(err) != CloudCodeEnroll {
		t.Fatalf("a VM that never boots: %v", err)
	}
	if world.minter.count() != 6 || len(world.adapter.replaced) != 1 || len(world.adapter.stacks) != 1 {
		t.Fatalf("%d invites, %d replaced, %d stacks", world.minter.count(), len(world.adapter.replaced), len(world.adapter.stacks))
	}
	if record := world.record(t, stackId); record.InviteCount != 2 || record.Step != CloudStepCreate {
		t.Fatalf("the record after the lapse: %+v", record)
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

// The vault with its settings directory listed, every read at one head.
type testCloudEnclaveFiles struct {
	*testEnclaveVault
}

// The enclaves whose newest version is no removal.
func (self *testCloudEnclaveFiles) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if args.Path != "enclaves" || !args.Fresh {
		return nil, errors.New("wrong enclave directory read")
	}
	listing := &EvsListing{HeadVersion: 1}
	for path, versions := range self.paths {
		name, found := strings.CutPrefix(path, enclaveSettingsDirectory)
		if !found || versions[len(versions)-1].removed {
			continue
		}
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
	}
	return listing, nil
}

// The path's versions at the listing's head.
func (self *testCloudEnclaveFiles) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	history, err := self.testEnclaveVault.History(ctx, args)
	if err == nil {
		history.HeadVersion = 1
	}
	return history, err
}

// No invite or VM without the provider that will check its evidence: nothing is begun, and where the rule that says so
// (canMake) let one through, create still stops before the invite.
func TestCloudCreateRefusesUnverifiedEnclaveEvidence(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	files, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{
		Self:      func() (Id, error) { return world.store.phone, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return world.store.authority, nil },
		Vault: func(repoId Id) MemberHarnessConfigVault {
			if repoId != world.store.vaultId {
				return nil
			}
			return &testCloudEnclaveFiles{testEnclaveVault: world.store.vault}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.wizard.args.EnclaveFiles = files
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
	if err := world.wizard.Delete(t.Context(), stackId, false); CloudErrorCode(err) != CloudCodeHoldsStore || world.adapter.count("delete") != 0 {
		t.Fatalf("the revoked holder's delete: %v", err)
	}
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

// The network keeps a revoked sidecar's row, and admits it no more: a delete goes on once the VM's device is revoked.
func TestCloudAdmittedEndsAtTheRevocation(t *testing.T) {
	world := newRevokeTestWorld(t)
	for _, step := range []struct {
		sidecarId Id
		revokedAt uint64
		admitted  bool
	}{
		{sidecarId: world.otherId, admitted: true},
		{sidecarId: world.otherId, revokedAt: world.n + 1},
		{sidecarId: NewId()},
	} {
		if step.revokedAt != 0 {
			world.editRow(step.sidecarId, func(row *bridge.SidecarRow) { row.RevokedAt = step.revokedAt })
		}
		if admitted := world.sidecar.cloudAdmitted(step.sidecarId); admitted != step.admitted {
			t.Errorf("a sidecar revoked at %d: admitted %t, want %t", step.revokedAt, admitted, step.admitted)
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

// A create cut off after AWS stopped the VM for its new invite goes on by starting it; one whose VM runs starts nothing.
func TestCloudCreateStartsAVmLeftStoppedByAReplacement(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	world.adapter.silent = true
	world.rebuild(t, &testCloudReplacingAdapter{testCloudAdapter: world.adapter})
	world.adapter.failOnce["replace_invite"] = errors.New("the app closed while the VM was stopped")
	if _, err := world.wizard.Create(t.Context(), testCloudCreateParams()); err == nil || world.adapter.count("start") != 0 {
		t.Fatalf("the create cut off in its replacement: %v", err)
	}
	stackId := world.onlyStackId(t)
	stack := world.adapter.stacks[stackId]
	stack.state, stack.console = "stopped", []byte(testCloudBootLine(world.adapter.vmSidecarId))
	resumed, err := world.wizard.Create(t.Context(), &CloudCreateParams{StackId: &stackId})
	if err != nil || resumed.Pending != "admission" || stack.state != "running" || world.adapter.count("start") != 1 {
		t.Fatalf("the resumed create: %+v, %v, %d starts", resumed, err, world.adapter.count("start"))
	}
}
