//go:build !sidecar_http && !sidecar_page && !ios_extension

// A fake of a cloud's APIs for the wizard and its adapters (§22.4, owner decision 817, STORAGE-814 T65): its stacks in
// memory on the Net's clock, an IAM that grants a credential one account's stack alone, and every call kept with the
// credential it carried for FS-144's scope and privacy checks. Its VMs write their boot line to the serial console when
// the test says they booted, and an enclave's evidence lines when the test writes them (AppendConsole). An enclave
// kind's VM keeps B and the nonce in its metadata beside the invite (EnclaveMetadata), and its VM alone can be deleted,
// its data disk kept (DeleteVm, D-ENC-19), or deleted after it by its own id (DeleteDataDisk). What the cloud says of the
// next stack's disk is the one its create made, or another history (SetNextDisk). It names no real project, account or
// endpoint.

package sidecartest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The VM states the fake reports.
const (
	FakeCloudRunning = "running"
	FakeCloudStopped = "stopped"
	FakeCloudGone    = "gone"
)

// One call the fake answered or refused: the operation, the stack it named, and the credential it carried (its account
// and a digest of its identifiers, never the identifiers themselves).
type CloudCall struct {
	Op                string
	StackId           sidecar.Id
	Account           string
	CredentialSha256  string
	Refused           string
	CredentialPresent bool
}

// What one credential may do: the stacks of one account.
type FakeCloudGrant struct {
	Account  string
	StackIds []sidecar.Id
}

// One stack the fake holds.
type fakeCloudStack struct {
	resources   *sidecar.CloudStackResources
	plan        sidecar.CloudPlan
	invite      string
	console     []byte
	state       string
	identities  []*sidecar.CloudDeviceIdentity
	inviteCount int
	// an enclave kind's B and nonce, beside the invite in the VM's metadata
	bootstrap []byte
	nonce     []byte
	// the VM was deleted alone: its data disk and the stack's identities stand
	vmDeleted bool
	// the data disk: its id, when it was attached to the VM, what else it is (SetNextDisk), and that it was deleted alone
	diskId         string
	diskAttachedAt time.Time
	diskHistory    FakeCloudDisk
	diskDeleted    bool
}

// What a stack's data disk is in the cloud beside the empty one its create made, "" for that one.
type FakeCloudDisk string

const (
	// It stood there before the create, which found it.
	FakeCloudDiskFound FakeCloudDisk = "found"
	// It was made from a snapshot.
	FakeCloudDiskCopied FakeCloudDisk = "copied"
	// Another machine has it attached too.
	FakeCloudDiskShared FakeCloudDisk = "shared"
	// It was taken off a machine before.
	FakeCloudDiskMoved FakeCloudDisk = "moved"
	// Another disk stands under its name since.
	FakeCloudDiskReplaced FakeCloudDisk = "replaced"
	// The cloud says nothing of it.
	FakeCloudDiskUnread FakeCloudDisk = "unread"
)

// A cloud in memory (the file's comment). Its zero value is not usable: Net.AddCloud or NewFakeCloud makes one.
type FakeCloud struct {
	cloud string
	clock *FakeClock

	stateLock sync.Mutex
	grants    map[string]*FakeCloudGrant
	stacks    map[sidecar.Id]*fakeCloudStack
	calls     []*CloudCall
	// the next stack's (SetNextDisk)
	nextDisk FakeCloudDisk
}

// A cloud named cloud ("gcp" or "aws") on the Net's clock.
func (self *Net) AddCloud(cloud string) *FakeCloud {
	return NewFakeCloud(cloud, self.clock)
}

// A cloud named cloud on clock, for a test with no Net.
func NewFakeCloud(cloud string, clock *FakeClock) *FakeCloud {
	return &FakeCloud{cloud: cloud, clock: clock, grants: map[string]*FakeCloudGrant{}, stacks: map[sidecar.Id]*fakeCloudStack{}}
}

// Grants a credential of account the stacks named, in place of what it held.
func (self *FakeCloud) Grant(grant *FakeCloudGrant) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.grants[grant.Account] = &FakeCloudGrant{Account: grant.Account, StackIds: slices.Clone(grant.StackIds)}
}

// Takes every grant of account away, as an owner removing the device's access would.
func (self *FakeCloud) Revoke(account string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.grants, account)
}

// Every call so far, oldest first.
func (self *FakeCloud) Calls() []*CloudCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := make([]*CloudCall, 0, len(self.calls))
	for _, call := range self.calls {
		copied := *call
		calls = append(calls, &copied)
	}
	return calls
}

// The stack's VM writes its boot line for sidecarId and safety to its serial console.
func (self *FakeCloud) Boot(stackId sidecar.Id, sidecarId sidecar.Id, safety string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack, ok := self.stacks[stackId]
	if !ok {
		return fmt.Errorf("fake cloud %s holds no stack %s", self.cloud, stackId)
	}
	stack.console = fmt.Appendf(stack.console, "[    1.000000] ur-sidecar starting\r\nur-cloud-v1 boot sidecar_id=%x safety=%s\n", sidecarId[:], safety)
	return nil
}

// The invite the stack's metadata holds now, for the boot fake to read.
func (self *FakeCloud) Invite(stackId sidecar.Id) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack, ok := self.stacks[stackId]
	if !ok {
		return "", false
	}
	return stack.invite, true
}

// The enclave kind's B and nonce the stack's metadata holds, for a guest fake to read; false where the cloud holds no
// such stack or its VM holds none.
func (self *FakeCloud) EnclaveMetadata(stackId sidecar.Id) ([]byte, []byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack, ok := self.stacks[stackId]
	if !ok || stack.state == FakeCloudGone || stack.vmDeleted || len(stack.bootstrap) == 0 {
		return nil, nil, false
	}
	return slices.Clone(stack.bootstrap), slices.Clone(stack.nonce), true
}

// The stack's VM writes output to its serial console after what it holds, as an enclave's evidence lines.
func (self *FakeCloud) AppendConsole(stackId sidecar.Id, output []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack, ok := self.stacks[stackId]
	if !ok || stack.state == FakeCloudGone || stack.vmDeleted {
		return fmt.Errorf("fake cloud %s runs no VM for stack %s", self.cloud, stackId)
	}
	stack.console = append(stack.console, output...)
	return nil
}

// One stack as the cloud holds it, for an oracle reading the cloud's own state (FI-35): its resources, the VM's state,
// the identities its trust store holds by certificate fingerprint, and how many invites its metadata took.
type FakeCloudStack struct {
	Resources   *sidecar.CloudStackResources
	MachineType string
	DataDiskGiB int64
	State       string
	VmDeleted   bool
	DiskDeleted bool
	// the stack's trusted identities, by their certificates' SHA-256
	Identities  []string
	InviteCount int
}

// Every stack the cloud holds, a gone one included, in no order.
func (self *FakeCloud) Stacks() []*FakeCloudStack {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stacks := make([]*FakeCloudStack, 0, len(self.stacks))
	for _, stack := range self.stacks {
		identities := []string{}
		for _, identity := range stack.identities {
			identities = append(identities, identity.CertificateSha256)
		}
		stacks = append(stacks, &FakeCloudStack{
			Resources: cloneFakeCloudResources(stack.resources), MachineType: stack.plan.MachineType, DataDiskGiB: stack.plan.DataDiskGiB,
			State: stack.state, VmDeleted: stack.vmDeleted, DiskDeleted: stack.diskDeleted, Identities: identities, InviteCount: stack.inviteCount,
		})
	}
	return stacks
}

// The next stack made has disk as its data disk.
func (self *FakeCloud) SetNextDisk(disk FakeCloudDisk) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextDisk = disk
}

// Whether the stack's VM was deleted apart from the stack, whatever became of its data disk.
func (self *FakeCloud) VmDeleted(stackId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stack, ok := self.stacks[stackId]
	return ok && stack.state != FakeCloudGone && stack.vmDeleted
}

// The adapter the wizard calls, reading each stack's credential from credentials, as a real adapter reads the
// credential kept on the device.
func (self *FakeCloud) Adapter(credentials *sidecar.CloudCredentialStore) sidecar.CloudAdapter {
	return &fakeCloudAdapter{cloud: self, credentials: credentials}
}

// The call's record, and its refusal where the credential's grant does not name the stack (the IAM): no credential is
// CLOUD_SIGN_IN, one outside its grant CLOUD_ACCESS_REMOVED. The caller holds stateLock.
func (self *FakeCloud) authorize(op string, stackId sidecar.Id, credential *sidecar.CloudCredential) error {
	call := &CloudCall{Op: op, StackId: stackId, CredentialPresent: credential != nil}
	self.calls = append(self.calls, call)
	if credential == nil {
		call.Refused = sidecar.CloudCodeSignIn
		return &sidecar.CloudError{Code: sidecar.CloudCodeSignIn, Reason: "no credential for the stack on this device"}
	}
	call.Account = credential.Account
	call.CredentialSha256 = fakeCloudCredentialDigest(credential)
	grant, ok := self.grants[credential.Account]
	if !ok || credential.Cloud != self.cloud || credential.StackId != stackId || !slices.Contains(grant.StackIds, stackId) {
		call.Refused = sidecar.CloudCodeAccessRemoved
		return &sidecar.CloudError{Code: sidecar.CloudCodeAccessRemoved, Reason: "the cloud refused the device's credential"}
	}
	return nil
}

// A digest of the credential's identifiers, so a check can tell credentials apart without holding one.
func fakeCloudCredentialDigest(credential *sidecar.CloudCredential) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%s\x00%s\x00%s\x00", credential.Cloud, credential.StackId, credential.Account)
	keys := []string{}
	for key := range credential.Identifiers {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		fmt.Fprintf(digest, "%s=%s\x00", key, credential.Identifiers[key])
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// The wizard's view of a FakeCloud.
type fakeCloudAdapter struct {
	cloud       *FakeCloud
	credentials *sidecar.CloudCredentialStore
}

// The stack's kept credential, nil if the device holds none.
func (self *fakeCloudAdapter) credential(stackId sidecar.Id) (*sidecar.CloudCredential, error) {
	return self.credentials.Get(stackId)
}

// Runs op on the stack with the device's credential, under the IAM's check.
func (self *fakeCloudAdapter) run(op string, stackId sidecar.Id, body func(stack *fakeCloudStack) error) error {
	credential, err := self.credential(stackId)
	if err != nil {
		return err
	}
	self.cloud.stateLock.Lock()
	defer self.cloud.stateLock.Unlock()
	if err := self.cloud.authorize(op, stackId, credential); err != nil {
		return err
	}
	stack := self.cloud.stacks[stackId]
	if stack == nil || stack.state == FakeCloudGone {
		if op == "find" || op == "delete" {
			return body(nil)
		}
		return &sidecar.CloudError{Code: sidecar.CloudCodeUnknownStack, Reason: "the cloud holds no such stack"}
	}
	return body(stack)
}

// The cloud's name.
func (self *fakeCloudAdapter) Cloud() string {
	return self.cloud.cloud
}

// The plan as asked, its price from a catalog the fake makes up per machine type.
func (self *fakeCloudAdapter) Plan(ctx context.Context, args *sidecar.CloudPlanArgs) (*sidecar.CloudPlan, error) {
	self.cloud.stateLock.Lock()
	self.cloud.calls = append(self.cloud.calls, &CloudCall{Op: "plan"})
	self.cloud.stateLock.Unlock()
	machineType := "fake-" + args.Shape
	return &sidecar.CloudPlan{
		Cloud: args.Cloud, Kind: args.Kind, Shape: args.Shape, Region: args.Region, MachineType: machineType,
		DataDiskGiB: args.DataDiskGiB,
		Price:       &sidecar.CloudPrice{VmNanoUsdPerHour: 50_000_000, DiskNanoUsdPerHour: 1_000_000, Source: sidecar.CloudPriceSourceCatalog},
	}, nil
}

// The names under the credential's account that CreateStack takes.
func (self *fakeCloudAdapter) PlanStack(ctx context.Context, args *sidecar.CloudCreateArgs) (*sidecar.CloudStackResources, error) {
	credential, err := self.credential(args.StackId)
	if err != nil {
		return nil, err
	}
	if credential == nil {
		return nil, &sidecar.CloudError{Code: sidecar.CloudCodeSignIn, Reason: "this device keeps no credential for the stack"}
	}
	return self.names(args, credential), nil
}

func (self *fakeCloudAdapter) names(args *sidecar.CloudCreateArgs, credential *sidecar.CloudCredential) *sidecar.CloudStackResources {
	name := "ur-" + args.StackId.String()
	return &sidecar.CloudStackResources{
		StackId: args.StackId, Cloud: self.cloud.cloud, Account: credential.Account, Region: args.Plan.Region,
		Names: map[string]string{"instance": name, "disk": name + "-data"},
	}
}

// Makes the stack under the credential's account, its invite in the VM's metadata.
func (self *fakeCloudAdapter) CreateStack(ctx context.Context, args *sidecar.CloudCreateArgs) (*sidecar.CloudStackResources, error) {
	credential, err := self.credential(args.StackId)
	if err != nil {
		return nil, err
	}
	self.cloud.stateLock.Lock()
	defer self.cloud.stateLock.Unlock()
	if err := self.cloud.authorize("create", args.StackId, credential); err != nil {
		return nil, err
	}
	if stack, ok := self.cloud.stacks[args.StackId]; ok && stack.state != FakeCloudGone {
		return nil, &sidecar.CloudError{Code: sidecar.CloudCodeConflict, Reason: "the stack's resources exist"}
	}
	resources := self.names(args, credential)
	stack := &fakeCloudStack{
		resources: resources, plan: *args.Plan, invite: args.Invite, state: FakeCloudRunning, inviteCount: 1,
		bootstrap: slices.Clone(args.Bootstrap), nonce: slices.Clone(args.Nonce),
		diskId: sidecar.NewId().String(), diskAttachedAt: self.cloud.clock.Now(), diskHistory: self.cloud.nextDisk,
	}
	self.cloud.nextDisk = ""
	if args.Identity != nil {
		stack.identities = append(stack.identities, args.Identity)
	}
	self.cloud.stacks[args.StackId] = stack
	// only the create itself knows that it made the disk: the stack found later names no such id
	made := cloneFakeCloudResources(resources)
	if stack.diskHistory != FakeCloudDiskFound && (args.Plan.Kind == sidecar.CloudKindIndexerEnclave || args.Plan.Kind == sidecar.CloudKindAgentsEnclave) {
		made.Names[sidecar.CloudNameMadeDisk] = stack.diskId
	}
	return made, nil
}

// The stack by its label, nil where none exists.
func (self *fakeCloudAdapter) FindStack(ctx context.Context, stackId sidecar.Id) (*sidecar.CloudStackResources, error) {
	var resources *sidecar.CloudStackResources
	err := self.run("find", stackId, func(stack *fakeCloudStack) error {
		if stack != nil {
			resources = cloneFakeCloudResources(stack.resources)
		}
		return nil
	})
	return resources, err
}

// Nothing: the fake cloud's build names its client, templates and images.
func (self *fakeCloudAdapter) MissingToMake(kind string) string {
	return ""
}

// The serial console's first maxByteCount bytes.
func (self *fakeCloudAdapter) ReadConsole(ctx context.Context, resources *sidecar.CloudStackResources, maxByteCount int64) ([]byte, error) {
	var output []byte
	err := self.run("console", resources.StackId, func(stack *fakeCloudStack) error {
		if stack.vmDeleted {
			return errFakeCloudNoVm
		}
		output = stack.console[:min(int64(len(stack.console)), maxByteCount)]
		output = append([]byte{}, output...)
		return nil
	})
	return output, err
}

// Starts the VM.
func (self *fakeCloudAdapter) Start(ctx context.Context, resources *sidecar.CloudStackResources) error {
	return self.run("start", resources.StackId, func(stack *fakeCloudStack) error {
		if stack.vmDeleted {
			return errFakeCloudNoVm
		}
		stack.state = FakeCloudRunning
		return nil
	})
}

// Stops the VM.
func (self *fakeCloudAdapter) Stop(ctx context.Context, resources *sidecar.CloudStackResources) error {
	return self.run("stop", resources.StackId, func(stack *fakeCloudStack) error {
		if stack.vmDeleted {
			return errFakeCloudNoVm
		}
		stack.state = FakeCloudStopped
		return nil
	})
}

// Changes a stopped VM's machine type and grows its disk.
func (self *fakeCloudAdapter) Resize(ctx context.Context, resources *sidecar.CloudStackResources, machineType string, dataDiskGiB int64) error {
	return self.run("resize", resources.StackId, func(stack *fakeCloudStack) error {
		if stack.vmDeleted {
			return errFakeCloudNoVm
		}
		if stack.state != FakeCloudStopped {
			return &sidecar.CloudError{Code: sidecar.CloudCodeConflict, Reason: "the VM is running"}
		}
		if dataDiskGiB < stack.plan.DataDiskGiB {
			return &sidecar.CloudError{Code: sidecar.CloudCodeInvalid, Reason: "a disk does not shrink"}
		}
		stack.plan.MachineType, stack.plan.DataDiskGiB = machineType, dataDiskGiB
		return nil
	})
}

// Deletes the VM and its disk.
func (self *fakeCloudAdapter) Delete(ctx context.Context, resources *sidecar.CloudStackResources) error {
	return self.run("delete", resources.StackId, func(stack *fakeCloudStack) error {
		if stack == nil {
			return nil
		}
		stack.state = FakeCloudGone
		stack.console = nil
		stack.invite = ""
		return nil
	})
}

// Deletes the VM alone, its data disk and identities kept; a VM already deleted is no error.
func (self *fakeCloudAdapter) DeleteVm(ctx context.Context, resources *sidecar.CloudStackResources) error {
	return self.run("delete_vm", resources.StackId, func(stack *fakeCloudStack) error {
		stack.vmDeleted = true
		stack.console = nil
		stack.invite = ""
		stack.bootstrap, stack.nonce = nil, nil
		return nil
	})
}

// What the cloud says of the stack's data disk, nil once it was deleted.
func (self *fakeCloudAdapter) DataDisk(ctx context.Context, resources *sidecar.CloudStackResources) (*sidecar.CloudDataDisk, error) {
	var disk *sidecar.CloudDataDisk
	err := self.run("disk", resources.StackId, func(stack *fakeCloudStack) error {
		if stack.diskHistory == FakeCloudDiskUnread {
			return errors.New("the cloud answered nothing")
		}
		if stack.diskDeleted {
			return nil
		}
		disk = &sidecar.CloudDataDisk{
			Id: stack.diskId, IsLabelled: true, IsMadeEmpty: stack.diskHistory != FakeCloudDiskCopied, IsOnVm: !stack.vmDeleted,
			IsOnOther: stack.diskHistory == FakeCloudDiskShared, WasDetached: stack.vmDeleted || stack.diskHistory == FakeCloudDiskMoved,
			AttachedAt: stack.diskAttachedAt,
		}
		if stack.diskHistory == FakeCloudDiskReplaced {
			disk.Id = "another " + stack.diskId
		}
		return nil
	})
	return disk, err
}

// Deletes the stack's data disk alone, by its own id and attached to nothing.
func (self *fakeCloudAdapter) DeleteDataDisk(ctx context.Context, resources *sidecar.CloudStackResources, diskId string) error {
	return self.run("delete_disk", resources.StackId, func(stack *fakeCloudStack) error {
		if !stack.vmDeleted || stack.diskDeleted || stack.diskId != diskId || stack.diskHistory != "" {
			return &sidecar.CloudError{Code: sidecar.CloudCodeConflict, Reason: "the disk is another one or in use"}
		}
		stack.diskDeleted = true
		return nil
	})
}

// Adds a device's identity to the stack's pool.
func (self *fakeCloudAdapter) AddIdentity(ctx context.Context, resources *sidecar.CloudStackResources, identity *sidecar.CloudDeviceIdentity) error {
	return self.run("add_identity", resources.StackId, func(stack *fakeCloudStack) error {
		stack.identities = append(stack.identities, identity)
		return nil
	})
}

// Removes a device's identity by its certificate's fingerprint.
func (self *fakeCloudAdapter) RemoveIdentity(ctx context.Context, resources *sidecar.CloudStackResources, certificateSha256 string) error {
	return self.run("remove_identity", resources.StackId, func(stack *fakeCloudStack) error {
		stack.identities = slices.DeleteFunc(stack.identities, func(identity *sidecar.CloudDeviceIdentity) bool {
			return identity.CertificateSha256 == certificateSha256
		})
		return nil
	})
}

// The VM's state.
func (self *fakeCloudAdapter) Status(ctx context.Context, resources *sidecar.CloudStackResources) (*sidecar.CloudVmStatus, error) {
	status := &sidecar.CloudVmStatus{}
	err := self.run("status", resources.StackId, func(stack *fakeCloudStack) error {
		status.State = stack.state
		if stack.vmDeleted {
			status.State = FakeCloudGone
		}
		return nil
	})
	return status, err
}

// Replaces the VM's invite, once the first lapsed.
func (self *fakeCloudAdapter) ReplaceInvite(ctx context.Context, resources *sidecar.CloudStackResources, invite string) error {
	return self.run("replace_invite", resources.StackId, func(stack *fakeCloudStack) error {
		stack.invite = invite
		stack.inviteCount += 1
		return nil
	})
}

// A call on a stack whose VM was deleted alone.
var errFakeCloudNoVm = &sidecar.CloudError{Code: sidecar.CloudCodeUnknownStack, Reason: "the cloud holds no such VM"}

// A copy of resources.
func cloneFakeCloudResources(resources *sidecar.CloudStackResources) *sidecar.CloudStackResources {
	copied := *resources
	copied.Names = map[string]string{}
	for role, name := range resources.Names {
		copied.Names[role] = name
	}
	return &copied
}
