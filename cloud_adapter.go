//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The one seam that names a cloud (D-REPO-11; STORAGE-814 T65): the wizard (cloud_wizard.go) plans, creates, reads,
// starts, stops, resizes and deletes a stack only through a CloudAdapter, so the engine holds no cloud's API, and
// cloud_gcp*.go (T66) and cloud_aws*.go (T67) are each one implementation, reaching their cloud through its documented
// HTTPS APIs with the device's kept credential (cloud_credential.go) and linking no cloud SDK (§4.7). sidecartest's
// FakeCloud is the third, whose IAM refuses any call outside the stack's grant (§22.4).
//
// An adapter's errors carry no credential, token, invite or response body. A cloud that refuses this device's
// credential answers CloudCodeAccessRemoved; one this device holds no credential for, CloudCodeSignIn.

package sidecar

import (
	"context"
	"time"
)

// A plan's question: what to run, where.
type CloudPlanArgs struct {
	Cloud  string `json:"cloud"`
	Kind   string `json:"kind"`
	Shape  string `json:"shape"`
	Region string `json:"region"`
	// The data disk, in GiB; 0 for the offer's least.
	DataDiskGiB int64 `json:"data_disk_gib,omitempty"`
}

// What a plan answers: the offer resolved to a machine type, and its price where the cloud gives one.
type CloudPlan struct {
	Cloud       string `json:"cloud"`
	Kind        string `json:"kind"`
	Shape       string `json:"shape"`
	Region      string `json:"region"`
	MachineType string `json:"machine_type"`
	DataDiskGiB int64  `json:"data_disk_gib"`
	// The cloud's price for the plan (cloud_price.go), nil where none is known; billed by the cloud, never through the
	// compute balance (D-BAL-16).
	Price *CloudPrice `json:"price,omitempty"`
	// An enclave's label under the newest verified policy, who holds its machine and what the label means (CL5); all empty
	// for a cloud indexer, and where the policy pins no image for the machine. The wizard's own: an adapter sets none.
	Label      ComputeLabel `json:"label,omitempty"`
	Holder     string       `json:"holder,omitempty"`
	Disclosure string       `json:"disclosure,omitempty"`
}

// What CreateStack makes: the plan's VM and data disk, labelled with the stack id, its metadata (GCP) or user data
// (AWS) holding the invite and nothing else of the person's.
type CloudCreateArgs struct {
	StackId Id
	Plan    *CloudPlan
	// The single-use invite string, ur-authkey-<id>-<secret>#<bundle> (cloud_invite.go). A secret: the adapter writes
	// it to the VM's metadata alone, and the wizard erases its copy once CreateStack returns.
	Invite string
	// This device's identity, which the stack's trust store takes first.
	Identity *CloudDeviceIdentity
	// An enclave kind's B and the device's nonce for its evidence (DESIGN-COMPUTE §11.7's step 2 in the person's own
	// cloud), which the adapter writes beside the invite and nothing else: GCP's attributes ur-bootstrap and ur-nonce,
	// AWS's user data lines (QD-1840), each base64url. Neither is a secret. Nil for a cloud indexer.
	Bootstrap []byte
	Nonce     []byte
	// Where PlanStack put the stack, as its record keeps it: CreateStack makes it there and nowhere else.
	Planned *CloudStackResources
}

// A stack's resources as its cloud names them: the account (a GCP project or an AWS account number) and region, and
// each resource's name or id by its role ("instance", "disk", "network", "pool", ...). It holds no credential and no
// token, so the stack record keeps it whole.
type CloudStackResources struct {
	StackId Id                `json:"stack_id"`
	Cloud   string            `json:"cloud"`
	Account string            `json:"account"`
	Region  string            `json:"region"`
	Names   map[string]string `json:"names"`
}

// Names a stack's resources keep beside each adapter's own (CloudStackResources.Names).
const (
	// The VM's name and its data disk's.
	CloudNameInstance = "instance"
	CloudNameDisk     = "disk"
	// The cloud's own id of the data disk that this very CreateStack made for an enclave. Absent where the disk was there before, or the
	// cloud didn't say: then only the delete of the stack takes the disk away.
	CloudNameMadeDisk = "made_disk"
	// What a start whose enclave was refused left (cloud_enclave_refused.go): one of the values below.
	CloudNameLeft = "left"
	// The checks that refused it, as cloudEvidenceChecks names them, so that a rerun and each of the person's devices say
	// what the create said. Absent where no check did.
	CloudNameRefusedBy = "refused_by"
)

// CloudNameLeft's values: the VM, which could not be deleted, with its disk; the disk alone; neither.
const (
	CloudLeftVm      = "vm"
	CloudLeftDisk    = "disk"
	CloudLeftNothing = "nothing"
)

// A VM's state as its cloud reports it.
type CloudVmStatus struct {
	// running, stopped, starting, stopping, or gone where the cloud holds no such VM.
	State       string `json:"state"`
	MachineType string `json:"machine_type"`
	DataDiskGiB int64  `json:"data_disk_gib"`
	// Why the cloud stopped the VM, in its own words (DESIGN.md §18's CloudSetup: a stop the cloud made); empty for a
	// VM that runs, one the person stopped, and a stop the cloud says nothing of.
	Reason string `json:"reason,omitempty"`
}

// A device's identity the cloud trusts for a stack (D-ENC-21): its stack CA certificate, public, and that
// certificate's SHA-256, which names it.
type CloudDeviceIdentity struct {
	SidecarId         Id
	CaCertificateDer  []byte
	CertificateSha256 string
}

// A cloud's half of the wizard. Every method acts on one stack, named by its resources, under the device's kept
// credential, which the adapter reads itself.
type CloudAdapter interface {
	// The cloud's name, CloudGcp or CloudAws.
	Cloud() string
	// The plan's machine type and price, refusing CLOUD_NOT_OFFERED what the cloud does not offer there.
	Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error)
	// Where the stack of args is going to be, by names alone, which the wizard writes to its record before anything is
	// made: from then on whatever a making leaves behind can be found and deleted. It makes nothing and asks the cloud
	// nothing. CLOUD_SIGN_IN where no sign-in says in whose account. Account is empty where only the finished stack
	// tells it (AWS).
	PlanStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error)
	// Creates the stack: the VM, its data disk, and what the kept credential needs (the device's identity in the
	// cloud's trust store). Never reruns blind: the wizard calls FindStack first.
	CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error)
	// What this build lacks to make kind here, in words that name no secret: its sign-in client, its template, its image.
	// Empty where it lacks nothing. It asks the cloud nothing, and the wizard offers and makes nothing with an answer
	// (CloudWizard.canMake).
	MissingToMake(kind string) string
	// The stack labelled, tagged or named with stackId, nil without error where the cloud holds none. One whose making was
	// cut off right after its VM is finished first, so that this device can act on it.
	FindStack(ctx context.Context, stackId Id) (*CloudStackResources, error)
	// The VM's serial console output, at most maxByteCount bytes, refused whole past that.
	ReadConsole(ctx context.Context, stack *CloudStackResources, maxByteCount int64) ([]byte, error)
	// Starts the stopped VM.
	Start(ctx context.Context, stack *CloudStackResources) error
	// Stops the running VM.
	Stop(ctx context.Context, stack *CloudStackResources) error
	// Moves the VM to machineType and grows its data disk to dataDiskGiB (0: unchanged); a disk never shrinks.
	Resize(ctx context.Context, stack *CloudStackResources, machineType string, dataDiskGiB int64) error
	// Deletes the VM and its data disk, and the stack's identities; nothing of the stack is left. What is gone already
	// counts as deleted, so stack may also be PlanStack's, of which any part was made or none. Nil only where the cloud
	// itself answered for every part: a cloud that this device can't ask is an error.
	Delete(ctx context.Context, stack *CloudStackResources) error
	// Adds a device's identity to the stack's trust store (a provider on GCP, a trust anchor on AWS).
	AddIdentity(ctx context.Context, stack *CloudStackResources, identity *CloudDeviceIdentity) error
	// Removes the identity of the certificate whose SHA-256 is certificateSha256, closing that device's access.
	RemoveIdentity(ctx context.Context, stack *CloudStackResources, certificateSha256 string) error
	// The VM's state.
	Status(ctx context.Context, stack *CloudStackResources) (*CloudVmStatus, error)
}

// An adapter that can replace the invite in a VM's metadata while the VM waits (question storage-plan-cloud-restarts:
// GCP's setMetadata, AWS's user data while stopped). One without it answers CLOUD_ENROLL where the first invite
// expired.
type CloudInviteReplacer interface {
	ReplaceInvite(ctx context.Context, stack *CloudStackResources, invite string) error
}

// What a restarted enclave's VM boots with. The invite is a secret the VM alone reads; B and the nonce are none.
type CloudVmBoot struct {
	Bootstrap []byte
	Nonce     []byte
	Invite    string
}

// Refuses boot values an enclave cannot start on.
func (self *CloudVmBoot) check() error {
	if self == nil || len(self.Bootstrap) == 0 || len(self.Nonce) == 0 || self.Invite == "" {
		return cloudRefusal(CloudCodeInvalid, "an enclave boots with B, a nonce and an invite")
	}
	return nil
}

// An adapter that restarts a stack's VM on new boot values with the kept credential: GCP's setMetadata and AWS's user
// data while the VM is stopped (§11.7's fresh boot). It stops the VM, replaces all three values and starts it, and is
// safe to run again after any failure. The stack's identities, its data disk and the VM's own boot disk stay.
type CloudVmRestarter interface {
	RestartVm(ctx context.Context, stack *CloudStackResources, boot *CloudVmBoot) error
}

// The next VM of a stack (CloudVmMover).
type CloudNextVmArgs struct {
	// The VM NextVm named.
	Next        *CloudStackResources
	Kind        string
	MachineType string
	Boot        *CloudVmBoot
}

// An adapter that moves an enclave to a VM of the newest image, make before break, as an image update does
// (cloud_enclave_update.go): Google Cloud's. The kept credential makes nothing, so MakeNextVm and MoveDataDisk run on
// the person's sign-in for the stack and answer CLOUD_SIGN_IN without one. Each is safe to run again after any failure.
// AWS has none: there the person's own stack update would have to make the VM.
type CloudVmMover interface {
	// CLOUD_SIGN_IN unless the person's sign-in for the stack is at hand.
	MoveReady(stack *CloudStackResources) error
	// The stack with the VM of incarnation in its VM's place. Asks the cloud nothing.
	NextVm(stack *CloudStackResources, incarnation uint64) (*CloudStackResources, error)
	// Makes that VM from the release's image, with its boot values and no data disk, under the stack's identities. One
	// an earlier run made stays as it is.
	MakeNextVm(ctx context.Context, args *CloudNextVmArgs) error
	// Stops from's VM, takes the stack's data disk off it and attaches it to next's.
	MoveDataDisk(ctx context.Context, from *CloudStackResources, next *CloudStackResources) error
}

// An adapter that deletes a stack's VM alone, its data disk and the stack's identities kept, so the disk the network's
// store lives on, and the store choice, stand for the next incarnation (D-ENC-19). An enclave whose evidence the device
// refused loses its VM so, and its disk only by a CloudMadeDiskDeleter. An adapter without it creates no enclave kind: the
// wizard refuses before anything is made.
type CloudVmDeleter interface {
	DeleteVm(ctx context.Context, stack *CloudStackResources) error
}

// A stack's data disk as its cloud describes it now.
type CloudDataDisk struct {
	// The cloud's own id, which no other disk ever has, not even a later one of the same name.
	Id string
	// Whether it carries the stack's label.
	IsLabelled bool
	// Whether the cloud says that it was made from nothing: no image, snapshot or other disk.
	IsMadeEmpty bool
	// Whether it is attached to the stack's VM, and whether to any other machine.
	IsOnVm    bool
	IsOnOther bool
	// Whether it was ever taken off a machine, and when it was last attached to one; zero where the cloud doesn't say.
	WasDetached bool
	AttachedAt  time.Time
}

// An adapter that tells the data disk a CreateStack made from any other and can delete it by its own id: what lets a
// refused enclave's start take away the empty disk it made (cloud_enclave_refused.go). Without it the disk stays and the
// person is told.
type CloudMadeDiskDeleter interface {
	// The stack's data disk, nil without error where the cloud holds none.
	DataDisk(ctx context.Context, stack *CloudStackResources) (*CloudDataDisk, error)
	// Deletes the stack's data disk, refused unless its id is diskId and it is attached to nothing.
	DeleteDataDisk(ctx context.Context, stack *CloudStackResources, diskId string) error
}

// A place the setup sign-in lets a stack go: a GCP project, and whether billing is on there, nil where it was not read.
type CloudProject struct {
	Id             string `json:"id"`
	Name           string `json:"name,omitempty"`
	BillingEnabled *bool  `json:"billing_enabled,omitempty"`
}

// An adapter whose setup sign-in has the person pick the place the stack goes (GCP's project, DESIGN-UI CL2; question
// cloud-gcp-setup-sign-in-new-stack, QD-1857): the places start's token reaches once the sign-in came back
// (redirectUrl, or "" where the device's loopback took it), which leaves the sign-in open for EndSignIn to name one.
type CloudProjectLister interface {
	SignInProjects(ctx context.Context, start *CloudSignInStart, redirectUrl string) ([]*CloudProject, error)
}

// An adapter that can say whose sign-in it would make a stack under, as the cloud names the person: in a browser the page
// around the sign-in is no witness of that, so the person reads it before the making (cloud_confirm.go).
type CloudPersonNamer interface {
	// The address of the account that is signed in for stackId, else for a new stack. CLOUD_SIGN_IN without a live sign-in.
	SignedInAs(ctx context.Context, stackId Id) (string, error)
}

// An adapter that lets go of a sign-in nobody ends: what it holds for start, its loopback's port and its token, goes at
// once instead of at its lapse. One that was ended, or lapsed, has nothing left to let go of.
type CloudSignInLeaver interface {
	LeaveSignIn(start *CloudSignInStart)
}

// An adapter that holds a person's sign-in for a setup, which stackId's, or a new stack's where it is zero, needs no more:
// its making failed, or was left before it began.
type CloudSetupLeaver interface {
	LeaveSetup(stackId Id)
}

// An adapter whose sign-in needs a client that the release names: where it names none, the offer says that nobody can
// sign in, and no page shows a button that is always refused.
type CloudSignInNamed interface {
	SignsIn() bool
}

// The context key for the wait on a cloud sign in.
type cloudSignInWaitKey struct{}

// ctx under which an adapter that waits for its loopback's redirect waits as wait says: under the context it answers,
// calling the function it answers once the wait is over. A daemon ends the wait with its caller, and only the wait.
func withCloudSignInWait(ctx context.Context, wait func(ctx context.Context) (context.Context, func())) context.Context {
	return context.WithValue(ctx, cloudSignInWaitKey{}, wait)
}

// The wait ctx carries (withCloudSignInWait), else ctx itself.
func cloudSignInWait(ctx context.Context) (context.Context, func()) {
	if wait, _ := ctx.Value(cloudSignInWaitKey{}).(func(ctx context.Context) (context.Context, func())); wait != nil {
		return wait(ctx)
	}
	return ctx, func() {}
}

// An adapter's setup sign-in (§11.3's row): GCP's sign-in by §25.5's flow, AWS's quick-create link. Begin answers
// what the person opens; End takes what came back and keeps this device's credential (cloud_credential.go).
type CloudSignInAdapter interface {
	BeginSignIn(ctx context.Context, args *CloudSignInBeginArgs) (*CloudSignInStart, error)
	EndSignIn(ctx context.Context, start *CloudSignInStart, answer string) (*CloudCredential, error)
}

// An adapter whose stack the person makes in their own cloud's console, not the device through the cloud's API: AWS's
// quick-create link (§11.7's step 3 on AWS; question storage-plan-cloud-restarts, the invite minted at link time).
// Create's create step, finding no stack, asks it for the console's page with the invite and this device's identity
// in its parameters, opens that page as a setup sign-in and answers pending CloudPendingSignIn; the person approves
// the stack there, its Return to the app ends the sign-in (cloud.sign_in_end) and keeps this device's credential, and
// the next create finds the stack (FindStack) and goes on. The page carries the invite, so it goes only to the person's
// browser through a control session's reply, never to a log or an agent's context (I-7). The wizard never calls such
// an adapter's CreateStack.
type CloudConsoleCreator interface {
	CloudSignInAdapter
	// The console's page that creates the stack args name, and the adapter's state for EndSignIn.
	BeginConsoleCreate(ctx context.Context, args *CloudCreateArgs) (*CloudSignInStart, error)
}
