//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The cloud wizard's T2 world (§22.4, owner decision 817; STORAGE-814 T74; FS-143, FS-144, FI-35): the person's device, a
// real Sidecar in a real Daemon of Fs98World's admission network serving ur daemon's cloud.* methods, its wizard over a
// FakeCloud per cloud, and each VM the wizard makes started as a real Sidecar that enrolls with the invite its metadata
// holds and writes its boot line to the cloud's serial console, then waits for the person's admission, which the device
// approves (Decide) and the network's log takes.
//
// What stands in, and for what:
//
//   - FakeCloud's IAM grants a kept credential its own stack alone. The person's setup sign-in has no exchange here:
//     SignIn hands the device's stand-in adapter (CloudWorldAdapter) a sign-in, which it binds into the stack's kept
//     credential, in the device's keychain, when create first names the stack. The wizard cannot keep a new stack's
//     sign-in itself (CloudCredentialStore refuses the zero stack id), and the GCP adapter's sign-in (T66) and the AWS
//     adapter's quick-create link (T67) run against their own fakes in their own tests.
//   - The member's vault holds the stack records in the product (NewCloudVaultStackStore); CloudWorldStacks keeps them
//     in memory beside the device, so a kill of the wizard's device drops its memory and not its records. The settings
//     of the member's agents' enclaves are the product's store over a vault kept the same way (EnclaveFiles).
//   - The device's keychain namespace for its cloud keys and kept credentials is an in-memory SidecarSecrets of the
//     world's, which the wizard's keyring and credential store alone read. Every credential identifier a sign-in makes is
//     a secret of the Net's privacy capture, so §22.7's scan finds one that reaches CC1 to CC5.
//   - The daemon keeps one wizard per device until DropWizard, as ur daemon does (cli/cloud_methods.go). A direct
//     create waiting for admission must remember to wait for its result on resume. A standalone wizard for a crash
//     schedule starts fresh each time (Wizard). Its console wait gives up the baton (BarrierDriver.Blocking), so a
//     schedule moves the clock past it.
//   - A VM boots as soon as the cloud made it (AutoBoot): its Sidecar enrolls from the invite in its metadata and its
//     boot line is on the console before create reads it. A schedule that keeps a VM from booting turns AutoBoot off
//     and boots it with BootVm, with the invite its metadata holds then. An enclave kind's VM, B and the nonce in its
//     metadata, boots as the real cloud guest on the world's fake TEE (cloud_fake_tee.go).
//
// LoseAnswer arms the next call of an op to take effect at the cloud and lose its answer, which the wizard reads as a
// failure that is no refusal.
//
// The world is the Net's process CloudWorldProcessName, which FI-35's oracle reads (sidecartest/fault/fi35.go). Safe
// for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Net's process name the world runs under, which FI-35's oracle reads.
const CloudWorldProcessName = "cloud-custody"

// What a call's answer was, as CloudWorldCall keeps it.
const (
	CloudWorldAnswered = "answered"
	// The cloud refused it with a CloudError, whose code the call keeps.
	CloudWorldRefused = "refused"
	// The call failed with no refusal.
	CloudWorldFailed = "failed"
	// The cloud took the call, and its answer was lost on the way back (LoseAnswer).
	CloudWorldLost = "lost"
)

// The kinds of secret the world tells the Net's privacy capture about.
const (
	CloudWorldSecretCredential = "cloud credential"
	CloudWorldSecretSignIn     = "cloud sign-in"
)

// The world's tunables.
type CloudWorldSettings struct {
	// The clouds the device's wizard offers, each a FakeCloud of that name.
	Clouds []string
	// The account the person signs in with on each cloud: a GCP project, an AWS account.
	Accounts map[string]string
	// The wizard's settings; nil takes DefaultCloudSettings.
	Cloud *sidecar.CloudSettings
	// The longest one VM's enrollment may take, on real time.
	EnrollTimeout time.Duration
	// The bytes of each credential identifier and sign-in token a sign-in makes, at least the privacy capture's
	// SecretMinByteCount.
	SecretByteCount int
	// What the device verifies enclaves' evidence under and the TEE their VMs boot in (cloud_fake_tee.go); nil makes no
	// enclave, the wizard having no provider.
	Enclaves *CloudWorldEnclaves
	// Whether a plan names the machine type the wizard's settings offer for its shape, as the clouds' own adapters do, in
	// place of the fake's.
	OfferedMachines bool
}

// The defaults, a fresh value each call.
func DefaultCloudWorldSettings() *CloudWorldSettings {
	return &CloudWorldSettings{
		Clouds:          []string{sidecar.CloudGcp, sidecar.CloudAws},
		Accounts:        map[string]string{sidecar.CloudGcp: "synthetic-project-a", sidecar.CloudAws: "210987654321"},
		EnrollTimeout:   30 * time.Second,
		SecretByteCount: 32,
	}
}

// One call the device's adapter made of its cloud, in the world's order: the op, the stack it named (zero for a plan),
// and what came back. It holds no credential, token or invite.
type CloudWorldCall struct {
	Sequence uint64
	Cloud    string
	Op       string
	StackId  sidecar.Id
	// The name of the VM the call acts on, "" where it names none.
	Vm      string
	Outcome string
	// The refusal's code, for CloudWorldRefused.
	Code string
}

// One invite the device minted: a handle derived from its bearer, never the bearer, and when it lapses.
type CloudWorldInvite struct {
	Handle    string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// One enrollment a VM tried with the invite its metadata held: the invite's handle, and the sidecar it enrolled, zero
// where the api refused it.
type CloudWorldEnrollment struct {
	Sequence  uint64
	Cloud     string
	StackId   sidecar.Id
	Invite    string
	SidecarId sidecar.Id
	At        time.Time
	Refused   bool
}

// One kept credential bound to a stack, as FakeCloud digests it (fakeCloudCredentialDigest), in binding order.
type CloudWorldBinding struct {
	Sequence         uint64
	Cloud            string
	StackId          sidecar.Id
	Account          string
	CredentialSha256 string
}

// The person's setup sign-in, held for the next stack create names.
type cloudWorldSignIn struct {
	account     string
	identifiers map[string]string
}

// The world (the file's comment).
type CloudWorld struct {
	t             AdmissionT
	net           *Net
	settings      *CloudWorldSettings
	cloudSettings *sidecar.CloudSettings
	world         *Fs98World
	// The wizard's device.
	Host *Fs98Host

	clouds      map[string]*FakeCloud
	adapters    map[string]*CloudWorldAdapter
	secrets     *cloudWorldSecrets
	credentials *sidecar.CloudCredentialStore
	stacks      *CloudWorldStacks
	// the member's settings of its agents' enclaves
	enclaveFiles *sidecar.EnclaveSettingsStore
	// what the member's record says of them
	record cloudWorldEnclaveRecord

	wizardLock sync.Mutex
	wizard     *sidecar.CloudWizard
	// what a test gives each wizard of the daemon's before its first call (PrepareWizards); nil for nothing
	prepareWizard func(wizard *sidecar.CloudWizard) error

	stateLock   sync.Mutex
	sequence    uint64
	autoBoot    bool
	invites     []*CloudWorldInvite
	enrollments []*CloudWorldEnrollment
	bindings    []*CloudWorldBinding
	vms         map[sidecar.Id]*TestSidecar
	vmCount     int
	// every credential identifier a sign-in made, which no capture and no VM's metadata may hold
	secretValues [][]byte
	// the stacks whose store the person chose to lose, offered an export
	storeLossAccepted map[sidecar.Id]bool
	// the stacks the person made by hand in a cloud's console, and the digests of the console's own credentials
	handMade       map[sidecar.Id]bool
	consoleDigests map[string]bool
	// the device's enclave provider and the enclave VMs' guests, nil without CloudWorldSettings.Enclaves
	enclaves *cloudWorldEnclaveState
}

// A world on net's tier, its device the network owner's, settings nil for DefaultCloudWorldSettings. The caller closes
// it.
func NewCloudWorld(t AdmissionT, net *Net, settings *CloudWorldSettings) *CloudWorld {
	t.Helper()
	if settings == nil {
		settings = DefaultCloudWorldSettings()
	}
	cloudSettings := settings.Cloud
	if cloudSettings == nil {
		cloudSettings = sidecar.DefaultCloudSettings()
	}
	world := NewFs98World(t, net, &Fs98Settings{RecoveryBindings: true})
	owner := world.Admission().Owner()
	self := &CloudWorld{
		t: t, net: net, settings: settings, cloudSettings: cloudSettings, world: world,
		clouds: map[string]*FakeCloud{}, adapters: map[string]*CloudWorldAdapter{},
		secrets: &cloudWorldSecrets{values: map[string][]byte{}}, stacks: newCloudWorldStacks(),
		autoBoot: true, vms: map[sidecar.Id]*TestSidecar{}, storeLossAccepted: map[sidecar.Id]bool{},
		handMade: map[sidecar.Id]bool{}, consoleDigests: map[string]bool{},
	}
	self.credentials = sidecar.NewCloudCredentialStore(self.secrets)
	self.Host = world.AddHost("device", owner.MemberId, owner, 0)
	enclaveFiles, err := newCloudWorldEnclaveFiles(world.Admission().NetworkId(), owner.SidecarId, owner.MemberId)
	if err != nil {
		t.Fatal(err)
	}
	self.enclaveFiles = enclaveFiles
	for _, cloud := range settings.Clouds {
		if _, ok := settings.Accounts[cloud]; !ok {
			t.Fatalf("no account to sign in with on %s", cloud)
		}
		fake := net.AddCloud(cloud)
		self.clouds[cloud] = fake
		self.adapters[cloud] = &CloudWorldAdapter{
			world: self, cloud: cloud, fake: fake, inner: fake.Adapter(self.credentials),
			granted: map[string][]sidecar.Id{}, lost: map[string]int{}, replaced: make(chan struct{}),
		}
	}
	// ur daemon's cloud methods on the device's wizard
	backends := &sidecar.DaemonCloudBackends{Wizard: func(running *sidecar.Sidecar) (*sidecar.CloudWizard, error) {
		if running != self.Host.Sidecar.Sidecar() {
			return nil, errors.New("the world's wizard runs on its device alone")
		}
		return self.daemonWizard()
	}}
	for _, method := range sidecar.DaemonCloudMethods(backends) {
		if err := self.Host.Daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if settings.Enclaves != nil {
		self.startEnclaves(settings.Enclaves)
	}
	if _, err := net.AddProcess(CloudWorldProcessName, func(context.Context, string) (any, error) {
		return self, nil
	}); err != nil {
		t.Fatal(err)
	}
	return self
}

// Stops the device's daemon, the VMs' Sidecars and the network.
func (self *CloudWorld) Close() {
	self.endEnclaveVms()
	self.stateLock.Lock()
	vms := self.vms
	self.vms = map[sidecar.Id]*TestSidecar{}
	self.stateLock.Unlock()
	for _, vm := range vms {
		vm.Close()
	}
	self.world.Close()
}

// The network's log, its fixture devices and readers.
func (self *CloudWorld) Admission() *AdmissionNet {
	return self.world.Admission()
}

// The world's settings.
func (self *CloudWorld) Settings() *CloudWorldSettings {
	return self.settings
}

// The wizard's settings.
func (self *CloudWorld) CloudSettings() *sidecar.CloudSettings {
	return self.cloudSettings
}

// The cloud of that name.
func (self *CloudWorld) Cloud(cloud string) *FakeCloud {
	return self.clouds[cloud]
}

// The device's adapter for cloud.
func (self *CloudWorld) Adapter(cloud string) *CloudWorldAdapter {
	return self.adapters[cloud]
}

// The clouds the world runs, in the settings' order.
func (self *CloudWorld) Clouds() []string {
	return slices.Clone(self.settings.Clouds)
}

// The device's kept credentials, in its keychain.
func (self *CloudWorld) Credentials() *sidecar.CloudCredentialStore {
	return self.credentials
}

// The names of every record the device's cloud keychain namespace holds.
func (self *CloudWorld) KeychainNames() []string {
	names, _ := self.secrets.List("")
	return names
}

// The stack records, as the member's vault would hold them.
func (self *CloudWorld) Stacks() *CloudWorldStacks {
	return self.stacks
}

// The settings of the member's agents' enclaves, as the member's vault would hold them.
func (self *CloudWorld) EnclaveFiles() *sidecar.EnclaveSettingsStore {
	return self.enclaveFiles
}

// The next number of the world's order.
func (self *CloudWorld) next() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sequence += 1
	return self.sequence
}

// A fresh wizard for each ordinary FS-143 or FS-144 attempt. The invite in memory disappears with the attempt.
// An enclave's pass, admission and sealed settings belong to the daemon's wizard across calls.
func (self *CloudWorld) Wizard() (*sidecar.CloudWizard, error) {
	if self.enclaves != nil {
		return self.daemonWizard()
	}
	return self.newWizard()
}

// As in urCloudWizardCache, concurrent calls on this device share the first successfully built wizard.
func (self *CloudWorld) daemonWizard() (*sidecar.CloudWizard, error) {
	self.wizardLock.Lock()
	defer self.wizardLock.Unlock()
	if self.wizard != nil {
		return self.wizard, nil
	}
	wizard, err := self.newWizard()
	if err != nil {
		return nil, err
	}
	if self.prepareWizard != nil {
		if err := self.prepareWizard(wizard); err != nil {
			return nil, err
		}
	}
	self.wizard = wizard
	return wizard, nil
}

// Has prepare give the daemon's wizard, and each one a restart makes after it, what the world's device can't: a device
// that starts again has it as before.
func (self *CloudWorld) PrepareWizards(prepare func(wizard *sidecar.CloudWizard) error) error {
	self.wizardLock.Lock()
	defer self.wizardLock.Unlock()
	self.prepareWizard = prepare
	if self.wizard == nil {
		return nil
	}
	return prepare(self.wizard)
}

// A daemon restart loses in-memory progress, any enclave's pass, filing and sealed settings, and the release of the
// enclaves' image that the wizard's provider read. The stack records and the device's kept credentials survive.
func (self *CloudWorld) DropWizard() {
	self.wizardLock.Lock()
	defer self.wizardLock.Unlock()
	self.wizard = nil
}

// A new wizard on the device (Wizard).
func (self *CloudWorld) newWizard() (*sidecar.CloudWizard, error) {
	keyring, err := sidecar.NewCloudKeyring(&sidecar.CloudKeyringArgs{Secrets: self.secrets, Now: self.net.Clock().Now, Settings: self.cloudSettings})
	if err != nil {
		return nil, err
	}
	provider, err := self.newEnclaveProvider()
	if err != nil {
		return nil, err
	}
	adapters := map[string]sidecar.CloudAdapter{}
	for cloud, adapter := range self.adapters {
		adapters[cloud] = adapter
		if mover, ok := adapter.inner.(sidecar.CloudVmMover); ok {
			adapters[cloud] = &cloudWorldMover{CloudWorldAdapter: adapter, mover: mover}
		}
	}
	clock := self.net.Clock()
	return sidecar.NewCloudWizard(&sidecar.CloudWizardArgs{
		Sidecar: self.Host.Sidecar.Sidecar(), Adapters: adapters, Stacks: self.stacks, Keyring: keyring,
		Credentials: self.credentials, Minter: &cloudWorldMinter{world: self}, Enclaves: provider,
		EnclaveFiles: self.enclaveFiles, EnclaveRecord: self.record.member(self.Host.Device.SidecarId, self.enclaveFiles, clock),
		Clock: clock, Settings: self.cloudSettings,
		Wait: func(ctx context.Context, delay time.Duration) error {
			// the timer is set before the baton goes, so a step that moves the clock after this one finds it
			fired := clock.After(delay)
			var err error
			self.net.Barriers().Blocking(func() {
				select {
				case <-ctx.Done():
					err = ctx.Err()
				case <-fired:
				}
			})
			return err
		},
	})
}

// One call of method on the device's daemon from a confirmed control session, as the app's or ur's cloud screens make
// it after the person's yes; its error is the daemon's.
func (self *CloudWorld) Call(method string, params any, result any) error {
	return self.Host.Call(sidecar.DaemonModeControl, true, method, params, result)
}

// The person signs in to cloud on the device with the world's account: the next stack create names takes the kept
// credential it binds (the file's comment). For an existing stack, the person signs in again, the stack's kept
// credential is replaced at once, and an image update may move the stack.
func (self *CloudWorld) SignIn(cloud string, stackId sidecar.Id) error {
	adapter := self.adapters[cloud]
	if adapter == nil {
		return fmt.Errorf("the world runs no cloud %s", cloud)
	}
	signIn := &cloudWorldSignIn{account: self.settings.Accounts[cloud], identifiers: map[string]string{}}
	for _, role := range []string{"pool", "provider", "service_account"} {
		value := make([]byte, self.settings.SecretByteCount)
		if _, err := rand.Read(value); err != nil {
			return err
		}
		text := hex.EncodeToString(value)
		signIn.identifiers[role] = text
		self.net.Capture().AddSecret(CloudWorldSecretCredential, []byte(text))
		self.stateLock.Lock()
		self.secretValues = append(self.secretValues, []byte(text))
		self.stateLock.Unlock()
	}
	if stackId == (sidecar.Id{}) {
		adapter.stateLock.Lock()
		defer adapter.stateLock.Unlock()
		adapter.signIn = signIn
		return nil
	}
	if err := adapter.bindWith(stackId, signIn); err != nil {
		return err
	}
	adapter.fake.SignInFor(stackId)
	return nil
}

// The person removes the device's access in the cloud's console: every grant of the world's account on cloud goes.
func (self *CloudWorld) RevokeInConsole(cloud string) {
	adapter := self.adapters[cloud]
	adapter.stateLock.Lock()
	delete(adapter.granted, self.settings.Accounts[cloud])
	adapter.stateLock.Unlock()
	adapter.fake.Revoke(self.settings.Accounts[cloud])
}

// Every credential identifier a sign-in made so far.
func (self *CloudWorld) CredentialSecrets() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	secrets := [][]byte{}
	for _, secret := range self.secretValues {
		secrets = append(secrets, slices.Clone(secret))
	}
	return secrets
}

// The person, offered an export, chose to lose the store the stack's VM holds: its delete may go on.
func (self *CloudWorld) AcceptStoreLoss(stackId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.storeLossAccepted[stackId] = true
}

// Whether the person chose to lose the stack's store.
func (self *CloudWorld) StoreLossAccepted(stackId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.storeLossAccepted[stackId]
}

// The person makes a stack by hand in cloud's console, in account, under the console's own session, never the device's:
// a VM and disk the wizard did not make. Answers its stack id. The device's grant stays as it was.
func (self *CloudWorld) ConsoleCreate(ctx context.Context, cloud string, account string) (sidecar.Id, error) {
	adapter := self.adapters[cloud]
	if adapter == nil {
		return sidecar.Id{}, fmt.Errorf("the world runs no cloud %s", cloud)
	}
	stackId := sidecar.NewId()
	console := sidecar.NewCloudCredentialStore(&cloudWorldSecrets{values: map[string][]byte{}})
	credential := &sidecar.CloudCredential{Cloud: cloud, StackId: stackId, Account: account, Identifiers: map[string]string{"console": stackId.String()}}
	if err := console.Put(credential); err != nil {
		return sidecar.Id{}, err
	}
	self.stateLock.Lock()
	self.handMade[stackId] = true
	self.consoleDigests[fakeCloudCredentialDigest(credential)] = true
	self.stateLock.Unlock()
	adapter.stateLock.Lock()
	defer adapter.stateLock.Unlock()
	adapter.fake.Grant(&FakeCloudGrant{Account: account, StackIds: append(slices.Clone(adapter.granted[account]), stackId)})
	defer adapter.fake.Grant(&FakeCloudGrant{Account: account, StackIds: slices.Clone(adapter.granted[account])})
	plan := &sidecar.CloudPlan{Cloud: cloud, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", MachineType: "console-made", DataDiskGiB: 10}
	if _, err := adapter.fake.Adapter(console).CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: stackId, Plan: plan}); err != nil {
		return sidecar.Id{}, err
	}
	return stackId, nil
}

// Whether the person made the stack by hand in a console.
func (self *CloudWorld) HandMade(stackId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.handMade[stackId]
}

// Whether a credential of the digest is a console's own, the person's and not the device's.
func (self *CloudWorld) ConsoleDigest(credentialSha256 string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.consoleDigests[credentialSha256]
}

// The device presents the kept credential of stack from, its identifiers and account as account, for stack target: a
// record in its keychain naming target, as a device that reached past its grant would keep. Answers its removal.
func (self *CloudWorld) PresentCredential(from sidecar.Id, target sidecar.Id, account string) (func(), error) {
	kept, err := self.credentials.Get(from)
	if err != nil {
		return nil, err
	}
	if kept == nil {
		return nil, fmt.Errorf("the device keeps no credential for %s", from)
	}
	presented := *kept
	presented.StackId, presented.Account = target, account
	if err := self.credentials.Put(&presented); err != nil {
		return nil, err
	}
	return func() {
		self.credentials.Delete(target)
	}, nil
}

// Whether a VM boots as soon as its cloud made it.
func (self *CloudWorld) SetAutoBoot(autoBoot bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.autoBoot = autoBoot
}

// The handle of an invite: the first bytes of its bearer's SHA-256, which names it without carrying it.
func cloudWorldInviteHandle(bearer string) string {
	digest := sha256.Sum256([]byte(bearer))
	return hex.EncodeToString(digest[:8])
}

// The credential a VM's first start takes from the invite text its metadata holds: the bearer, and the anchor its
// #bundle carries (cli/cloud_boot_metadata.go reads it the same way), with the invite's handle.
func cloudWorldInviteCredential(invite string) (*sidecar.SidecarEnrollCredential, string, error) {
	bearer, encoded, ok := strings.Cut(strings.TrimSpace(invite), "#")
	if !ok || bearer == "" {
		return nil, "", errors.New("the VM's metadata holds no invite")
	}
	bundleBytes, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, "", errors.New("the invite's bundle does not decode")
	}
	bundle := &protocol.AuthKeyBundle{}
	if err := proto.Unmarshal(bundleBytes, bundle); err != nil || bundle.GetHead() == nil {
		return nil, "", errors.New("the invite's bundle does not decode")
	}
	credential := &sidecar.SidecarEnrollCredential{
		AuthKey: bearer,
		Anchor: &sidecar.SidecarEnrollAnchor{
			GenesisSha256: bytes.Clone(bundle.GetGenesisSha256()),
			HeadVersion:   bundle.GetHead().GetVersion(),
			HeadChain:     bytes.Clone(bundle.GetHead().GetChain()),
		},
	}
	return credential, cloudWorldInviteHandle(bearer), nil
}

// The VM of cloud's stack boots: a Sidecar of its own reads the invite its metadata holds now, enrolls with it, and
// writes its boot line, its sidecar id and safety number, to the serial console. An enrollment the api refuses is
// kept, and its error answered.
func (self *CloudWorld) BootVm(cloud string, stackId sidecar.Id) (*TestSidecar, error) {
	fake := self.clouds[cloud]
	if fake == nil {
		return nil, fmt.Errorf("the world runs no cloud %s", cloud)
	}
	if _, _, ok := fake.EnclaveMetadata(stackId); ok && self.enclaves != nil {
		return self.bootEnclaveVm(cloud, stackId)
	}
	invite, ok := fake.Invite(stackId)
	if !ok {
		return nil, fmt.Errorf("%s holds no stack %s", cloud, stackId)
	}
	vm, err := self.Enroll(cloud, stackId, invite)
	if err != nil {
		return nil, err
	}
	identity := vm.Sidecar().Identity()
	anchor, err := vm.Sidecar().Anchor()
	if err != nil {
		return nil, err
	}
	// the number the VM's first start computes (cli/cloud_boot.go), over its identity key's hash
	safety, err := sidecar.SafetyNumber(anchor.GenesisSha256, bridge.SigningKeyHash(identity.IdentityPublicKey))
	if err != nil {
		return nil, err
	}
	if err := fake.Boot(stackId, identity.SidecarId, safety); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.vms[stackId] = vm
	return vm, nil
}

// A new Sidecar enrolling with invite, as one whose start read it from cloud's stack's metadata: Online once enrolled,
// or the api's refusal, kept either way.
func (self *CloudWorld) Enroll(cloud string, stackId sidecar.Id, invite string) (*TestSidecar, error) {
	credential, handle, err := cloudWorldInviteCredential(invite)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.vmCount += 1
	name := fmt.Sprintf("vm%d", self.vmCount)
	self.stateLock.Unlock()
	ctx, cancel := context.WithTimeout(self.net.Context(), self.settings.EnrollTimeout)
	defer cancel()
	vm, err := self.net.StartSidecar(name, nil)
	if err != nil {
		return nil, err
	}
	if err := vm.AwaitState(ctx, sidecar.SidecarStateUnenrolled); err != nil {
		vm.Close()
		return nil, err
	}
	at := self.net.Clock().Now()
	enrollErr := vm.EnrollWith(ctx, credential)
	if enrollErr == nil {
		enrollErr = vm.AwaitState(ctx, sidecar.SidecarStateOnline)
	}
	enrollment := &CloudWorldEnrollment{Sequence: self.next(), Cloud: cloud, StackId: stackId, Invite: handle, At: at, Refused: true}
	if identity := vm.Sidecar().Identity(); enrollErr == nil && identity != nil {
		enrollment.SidecarId, enrollment.Refused = identity.SidecarId, false
	}
	self.stateLock.Lock()
	self.enrollments = append(self.enrollments, enrollment)
	self.stateLock.Unlock()
	if enrollment.Refused {
		vm.Close()
		if enrollErr == nil {
			enrollErr = errors.New("the VM enrolled with no identity")
		}
		return nil, enrollErr
	}
	return vm, nil
}

// The Sidecar of the stack's VM that booted last, nil before one did.
func (self *CloudWorld) Vm(stackId sidecar.Id) *TestSidecar {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.vms[stackId]
}

// The person approves the admission card the device holds for sidecarId, and the network's log takes it: what `ur
// approve` does after their yes. Answers the card's error, or that there was none.
func (self *CloudWorld) Approve(sidecarId sidecar.Id) error {
	for _, item := range self.Host.Pending() {
		if item.Kind == sidecar.SidecarApprovalAdmission && item.SidecarId != nil && *item.SidecarId == sidecarId {
			return self.Host.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove)
		}
	}
	return fmt.Errorf("the device holds no admission card for %s", sidecarId)
}

// Whether the network's log admits sidecarId.
func (self *CloudWorld) Admitted(sidecarId sidecar.Id) bool {
	return self.Admission().Admitted(&AdmissionDevice{SidecarId: sidecarId})
}

// Applies what api holds at every reader, the enclave VMs' followers among them.
func (self *CloudWorld) Settle() {
	self.world.Settle()
	self.catchUpEnclaveVms()
}

// Every invite minted so far.
func (self *CloudWorld) Invites() []*CloudWorldInvite {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	invites := []*CloudWorldInvite{}
	for _, invite := range self.invites {
		copied := *invite
		invites = append(invites, &copied)
	}
	return invites
}

// Every enrollment a VM tried so far.
func (self *CloudWorld) Enrollments() []*CloudWorldEnrollment {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	enrollments := []*CloudWorldEnrollment{}
	for _, enrollment := range self.enrollments {
		copied := *enrollment
		enrollments = append(enrollments, &copied)
	}
	return enrollments
}

// Every kept credential bound so far.
func (self *CloudWorld) Bindings() []*CloudWorldBinding {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bindings := []*CloudWorldBinding{}
	for _, binding := range self.bindings {
		copied := *binding
		bindings = append(bindings, &copied)
	}
	return bindings
}

// Every call the device's adapters made, in the world's order.
func (self *CloudWorld) Calls() []*CloudWorldCall {
	calls := []*CloudWorldCall{}
	for _, adapter := range self.adapters {
		calls = append(calls, adapter.Calls()...)
	}
	slices.SortFunc(calls, func(a *CloudWorldCall, b *CloudWorldCall) int {
		switch {
		case a.Sequence < b.Sequence:
			return -1
		case b.Sequence < a.Sequence:
			return 1
		}
		return 0
	})
	return calls
}

// What each VM's startup metadata holds now, by stack: the invite, and an enclave's B and nonce.
func (self *CloudWorld) StartupMetadata() map[sidecar.Id][]byte {
	metadata := map[sidecar.Id][]byte{}
	for _, fake := range self.clouds {
		for _, stack := range fake.Stacks() {
			stackId := stack.Resources.StackId
			var held []byte
			if invite, ok := fake.Invite(stackId); ok {
				held = append(held, invite...)
			}
			if bootstrap, nonce, ok := fake.EnclaveMetadata(stackId); ok {
				held = append(append(held, bootstrap...), nonce...)
			}
			metadata[stackId] = held
		}
	}
	return metadata
}

// The world's mint of a VM's invite: a one-use auth key in the device's network, which lapses after lifetime. On a tier
// that runs admin commands (NetSidecarTierAdminCommands, T3's) it is the product's own minter,
// sidecar.NewCloudAdminInviteMinter, running POST /network/auth-keys as the owner's admin command (cloud_invite.go,
// QD-1539); on T2's FakeApi, which runs none, the Net's NewAuthKey stands in for it.
type cloudWorldMinter struct {
	world *CloudWorld
}

// Mints the invite's key and keeps its handle and lapse.
func (self *cloudWorldMinter) MintCloudInvite(ctx context.Context, lifetime time.Duration) (*sidecar.AuthKey, error) {
	now := self.world.net.Clock().Now()
	networkId := self.world.Admission().NetworkId()
	runner, err := self.world.net.AdminCommands(ctx, networkId)
	if err != nil {
		return nil, err
	}
	var key *sidecar.AuthKey
	if runner != nil {
		key, err = sidecar.NewCloudAdminInviteMinter(runner).MintCloudInvite(ctx, lifetime)
		if err != nil {
			return nil, err
		}
	} else {
		bearer, err := self.world.net.NewAuthKey(ctx, &FakeApiAuthKeyArgs{NetworkId: networkId, Timeout: lifetime})
		if err != nil {
			return nil, err
		}
		key, err = sidecar.ParseAuthKey(bearer, nil)
		if err != nil {
			return nil, err
		}
	}
	bearer := key.Bearer()
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.invites = append(self.world.invites, &CloudWorldInvite{Handle: cloudWorldInviteHandle(bearer), IssuedAt: now, ExpiresAt: now.Add(lifetime)})
	return key, nil
}

// The device's adapter for one cloud (the file's comment): FakeCloud's, under the person's sign-in, its calls kept and
// their answers lost on request.
type CloudWorldAdapter struct {
	world *CloudWorld
	cloud string
	fake  *FakeCloud
	inner sidecar.CloudAdapter

	stateLock sync.Mutex
	// the person's sign-in the next stack create names takes
	signIn *cloudWorldSignIn
	// the stacks the cloud grants each account
	granted map[string][]sidecar.Id
	// how many answers of each op are still to be lost
	lost  map[string]int
	calls []*CloudWorldCall
	// closed and replaced at each invite the cloud's metadata takes in place of another
	replaced chan struct{}
}

// The answer a LoseAnswer call gives in place of the cloud's.
var ErrCloudWorldAnswerLost = errors.New("the cloud's answer was lost")

// The next count calls of op take effect at the cloud and lose their answers.
func (self *CloudWorldAdapter) LoseAnswer(op string, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lost[op] += count
}

// Every call so far, oldest first.
func (self *CloudWorldAdapter) Calls() []*CloudWorldCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []*CloudWorldCall{}
	for _, call := range self.calls {
		copied := *call
		calls = append(calls, &copied)
	}
	return calls
}

// The calls of op answered or lost, that is, that took effect at the cloud.
func (self *CloudWorldAdapter) Took(op string) int {
	count := 0
	for _, call := range self.Calls() {
		if call.Op == op && (call.Outcome == CloudWorldAnswered || call.Outcome == CloudWorldLost) {
			count += 1
		}
	}
	return count
}

// Binds the held sign-in into stackId's kept credential where the device keeps none for it.
func (self *CloudWorldAdapter) bind(stackId sidecar.Id) error {
	credential, err := self.world.credentials.Get(stackId)
	if err != nil || credential != nil {
		return err
	}
	self.stateLock.Lock()
	signIn := self.signIn
	self.signIn = nil
	self.stateLock.Unlock()
	if signIn == nil {
		// no sign-in: the cloud refuses the call for want of a credential
		return nil
	}
	return self.bindWith(stackId, signIn)
}

// Keeps signIn's credential as stackId's in the device's keychain, and has the cloud grant it the stack.
func (self *CloudWorldAdapter) bindWith(stackId sidecar.Id, signIn *cloudWorldSignIn) error {
	credential := &sidecar.CloudCredential{Cloud: self.cloud, StackId: stackId, Account: signIn.account, Identifiers: signIn.identifiers}
	if err := self.world.credentials.Put(credential); err != nil {
		return err
	}
	self.stateLock.Lock()
	if !slices.Contains(self.granted[signIn.account], stackId) {
		self.granted[signIn.account] = append(self.granted[signIn.account], stackId)
	}
	grant := &FakeCloudGrant{Account: signIn.account, StackIds: slices.Clone(self.granted[signIn.account])}
	self.stateLock.Unlock()
	self.fake.Grant(grant)
	binding := &CloudWorldBinding{
		Sequence: self.world.next(), Cloud: self.cloud, StackId: stackId, Account: signIn.account,
		CredentialSha256: fakeCloudCredentialDigest(credential),
	}
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.bindings = append(self.world.bindings, binding)
	return nil
}

// Runs one call of op on stackId and keeps it (doOn).
func (self *CloudWorldAdapter) do(op string, stackId sidecar.Id, call func() error) error {
	return self.doOn(op, &sidecar.CloudStackResources{StackId: stackId}, call)
}

// Runs one call of op on stack's VM and keeps it: a lost answer where one is armed and the cloud took the call.
func (self *CloudWorldAdapter) doOn(op string, stack *sidecar.CloudStackResources, call func() error) error {
	err := call()
	record := &CloudWorldCall{
		Sequence: self.world.next(), Cloud: self.cloud, Op: op, StackId: stack.StackId, Vm: stack.Names["instance"], Outcome: CloudWorldAnswered,
	}
	cloudErr := &sidecar.CloudError{}
	switch {
	case err == nil:
		self.stateLock.Lock()
		if 0 < self.lost[op] {
			self.lost[op] -= 1
			record.Outcome = CloudWorldLost
			err = ErrCloudWorldAnswerLost
		}
		self.stateLock.Unlock()
	case errors.As(err, &cloudErr):
		record.Outcome, record.Code = CloudWorldRefused, cloudErr.Code
	default:
		record.Outcome = CloudWorldFailed
	}
	self.stateLock.Lock()
	self.calls = append(self.calls, record)
	self.stateLock.Unlock()
	return err
}

// The cloud's name.
func (self *CloudWorldAdapter) Cloud() string {
	return self.cloud
}

// What the fake lacks.
func (self *CloudWorldAdapter) MissingToMake(kind string) string {
	return self.inner.MissingToMake(kind)
}

// The fake's plan, on the offer's machine where the world's settings say so.
func (self *CloudWorldAdapter) Plan(ctx context.Context, args *sidecar.CloudPlanArgs) (*sidecar.CloudPlan, error) {
	var plan *sidecar.CloudPlan
	err := self.do("plan", sidecar.Id{}, func() error {
		var err error
		plan, err = self.inner.Plan(ctx, args)
		if err == nil && self.world.settings.OfferedMachines {
			plan.MachineType = self.world.cloudSettings.Clouds[self.cloud].ShapeMachineTypes[args.Shape]
		}
		return err
	})
	return plan, err
}

// The fake's names for the stack. No call of the cloud's.
func (self *CloudWorldAdapter) PlanStack(ctx context.Context, args *sidecar.CloudCreateArgs) (*sidecar.CloudStackResources, error) {
	if err := self.bind(args.StackId); err != nil {
		return nil, err
	}
	return self.inner.PlanStack(ctx, args)
}

// Makes the stack under the kept credential the person's sign-in binds to it, and boots its VM where AutoBoot holds.
func (self *CloudWorldAdapter) CreateStack(ctx context.Context, args *sidecar.CloudCreateArgs) (*sidecar.CloudStackResources, error) {
	if err := self.bind(args.StackId); err != nil {
		return nil, err
	}
	var resources *sidecar.CloudStackResources
	err := self.do("create", args.StackId, func() error {
		var err error
		resources, err = self.inner.CreateStack(ctx, args)
		return err
	})
	if err != nil && !errors.Is(err, ErrCloudWorldAnswerLost) {
		return nil, err
	}
	// the cloud made the VM, whether or not its answer came back
	if bootErr := self.world.bootMade(self.cloud, args.StackId); bootErr != nil {
		return nil, bootErr
	}
	if err != nil {
		return nil, err
	}
	return resources, nil
}

// The stack by its label, under the kept credential the person's sign-in binds to it.
func (self *CloudWorldAdapter) FindStack(ctx context.Context, stackId sidecar.Id) (*sidecar.CloudStackResources, error) {
	if err := self.bind(stackId); err != nil {
		return nil, err
	}
	var resources *sidecar.CloudStackResources
	err := self.do("find", stackId, func() error {
		var err error
		resources, err = self.inner.FindStack(ctx, stackId)
		return err
	})
	return resources, err
}

// The VM's serial console.
func (self *CloudWorldAdapter) ReadConsole(ctx context.Context, stack *sidecar.CloudStackResources, maxByteCount int64) ([]byte, error) {
	var output []byte
	err := self.doOn("console", stack, func() error {
		var err error
		output, err = self.inner.ReadConsole(ctx, stack, maxByteCount)
		return err
	})
	return output, err
}

// Starts the VM.
func (self *CloudWorldAdapter) Start(ctx context.Context, stack *sidecar.CloudStackResources) error {
	return self.doOn("start", stack, func() error {
		return self.inner.Start(ctx, stack)
	})
}

// Stops the VM; an enclave VM's guest ends with it.
func (self *CloudWorldAdapter) Stop(ctx context.Context, stack *sidecar.CloudStackResources) error {
	err := self.doOn("stop", stack, func() error {
		return self.inner.Stop(ctx, stack)
	})
	if err == nil || errors.Is(err, ErrCloudWorldAnswerLost) {
		self.world.endEnclaveVm(stack)
	}
	return err
}

// Resizes the stopped VM and grows its disk.
func (self *CloudWorldAdapter) Resize(ctx context.Context, stack *sidecar.CloudStackResources, machineType string, dataDiskGiB int64) error {
	return self.doOn("resize", stack, func() error {
		return self.inner.Resize(ctx, stack, machineType, dataDiskGiB)
	})
}

// Deletes the stack's VMs and its disk; an enclave VM's guest ends with it.
func (self *CloudWorldAdapter) Delete(ctx context.Context, stack *sidecar.CloudStackResources) error {
	err := self.doOn("delete", stack, func() error {
		return self.inner.Delete(ctx, stack)
	})
	if err == nil || errors.Is(err, ErrCloudWorldAnswerLost) {
		self.world.endEnclaveVm(&sidecar.CloudStackResources{StackId: stack.StackId})
	}
	return err
}

// Adds a device's identity to the stack's trusted list.
func (self *CloudWorldAdapter) AddIdentity(ctx context.Context, stack *sidecar.CloudStackResources, identity *sidecar.CloudDeviceIdentity) error {
	return self.do("add_identity", stack.StackId, func() error {
		return self.inner.AddIdentity(ctx, stack, identity)
	})
}

// Removes a device's identity from the stack's trusted list.
func (self *CloudWorldAdapter) RemoveIdentity(ctx context.Context, stack *sidecar.CloudStackResources, certificateSha256 string) error {
	return self.do("remove_identity", stack.StackId, func() error {
		return self.inner.RemoveIdentity(ctx, stack, certificateSha256)
	})
}

// The VM's state.
func (self *CloudWorldAdapter) Status(ctx context.Context, stack *sidecar.CloudStackResources) (*sidecar.CloudVmStatus, error) {
	var status *sidecar.CloudVmStatus
	err := self.doOn("status", stack, func() error {
		var err error
		status, err = self.inner.Status(ctx, stack)
		return err
	})
	return status, err
}

// Replaces the invite in the VM's metadata, waking AwaitInvite.
func (self *CloudWorldAdapter) ReplaceInvite(ctx context.Context, stack *sidecar.CloudStackResources, invite string) error {
	replacer, ok := self.inner.(sidecar.CloudInviteReplacer)
	if !ok {
		return errors.New("the fake replaces no invite")
	}
	err := self.doOn("replace_invite", stack, func() error {
		return replacer.ReplaceInvite(ctx, stack, invite)
	})
	if err == nil || errors.Is(err, ErrCloudWorldAnswerLost) {
		self.stateLock.Lock()
		close(self.replaced)
		self.replaced = make(chan struct{})
		self.stateLock.Unlock()
	}
	return err
}

// Waits, giving up the baton, until the stack's metadata holds its count-th invite, as a VM that boots late would find
// the wizard's replacement there; ctx's end stops the wait.
func (self *CloudWorldAdapter) AwaitInvite(ctx context.Context, stackId sidecar.Id, count int) error {
	for {
		self.stateLock.Lock()
		replaced := self.replaced
		self.stateLock.Unlock()
		for _, stack := range self.fake.Stacks() {
			if stack.Resources.StackId == stackId && count <= stack.InviteCount {
				return nil
			}
		}
		var err error
		self.world.net.Barriers().Blocking(func() {
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-replaced:
			}
		})
		if err != nil {
			return err
		}
	}
}

// Deletes the VM alone, its disk kept.
func (self *CloudWorldAdapter) DeleteVm(ctx context.Context, stack *sidecar.CloudStackResources) error {
	deleter, ok := self.inner.(sidecar.CloudVmDeleter)
	if !ok {
		return errors.New("the fake deletes no VM alone")
	}
	err := self.doOn("delete_vm", stack, func() error {
		return deleter.DeleteVm(ctx, stack)
	})
	if err == nil || errors.Is(err, ErrCloudWorldAnswerLost) {
		self.world.endEnclaveVm(stack)
	}
	return err
}

// Restarts the VM on new boot values: the guest that ran ends, and the next boots where AutoBoot holds, whether or not
// the cloud's answer came back.
func (self *CloudWorldAdapter) RestartVm(ctx context.Context, stack *sidecar.CloudStackResources, boot *sidecar.CloudVmBoot) error {
	restarter, ok := self.inner.(sidecar.CloudVmRestarter)
	if !ok {
		return errors.New("the fake restarts no VM")
	}
	err := self.doOn("restart", stack, func() error {
		return restarter.RestartVm(ctx, stack, boot)
	})
	if err != nil && !errors.Is(err, ErrCloudWorldAnswerLost) {
		return err
	}
	self.world.dropEnclaveVm(stack)
	if bootErr := self.world.bootMade(self.cloud, stack.StackId); bootErr != nil {
		return bootErr
	}
	return err
}

// Boots the VM the cloud just made or started, where AutoBoot holds.
func (self *CloudWorld) bootMade(cloud string, stackId sidecar.Id) error {
	self.stateLock.Lock()
	autoBoot := self.autoBoot
	self.stateLock.Unlock()
	if !autoBoot {
		return nil
	}
	if _, err := self.BootVm(cloud, stackId); err != nil {
		return fmt.Errorf("the VM did not boot: %w", err)
	}
	return nil
}

// The device's adapter for a cloud whose enclaves move to another VM (sidecar.CloudVmMover): Google Cloud's.
type cloudWorldMover struct {
	*CloudWorldAdapter
	mover sidecar.CloudVmMover
}

// Whether the person's sign-in for the stack is at hand, which asks the cloud nothing.
func (self *cloudWorldMover) MoveReady(stack *sidecar.CloudStackResources) error {
	return self.mover.MoveReady(stack)
}

// The stack on the VM of incarnation.
func (self *cloudWorldMover) NextVm(stack *sidecar.CloudStackResources, incarnation uint64) (*sidecar.CloudStackResources, error) {
	return self.mover.NextVm(stack, incarnation)
}

// Makes the next VM beside the one that runs, which boots where AutoBoot holds, whether or not the cloud's answer came
// back.
func (self *cloudWorldMover) MakeNextVm(ctx context.Context, args *sidecar.CloudNextVmArgs) error {
	err := self.doOn("make_next", args.Next, func() error {
		return self.mover.MakeNextVm(ctx, args)
	})
	if err != nil && !errors.Is(err, ErrCloudWorldAnswerLost) {
		return err
	}
	if !self.world.enclaveVmBooted(args.Next) {
		// a deleted VM's name may be this one's again
		self.world.dropEnclaveVm(args.Next)
		if bootErr := self.world.bootMade(self.cloud, args.Next.StackId); bootErr != nil {
			return bootErr
		}
	}
	return err
}

// Moves the data disk to next's VM; the guest of the VM that had it ends with that VM's stop.
func (self *cloudWorldMover) MoveDataDisk(ctx context.Context, from *sidecar.CloudStackResources, next *sidecar.CloudStackResources) error {
	err := self.doOn("move_disk", next, func() error {
		return self.mover.MoveDataDisk(ctx, from, next)
	})
	if err == nil || errors.Is(err, ErrCloudWorldAnswerLost) {
		self.world.endEnclaveVm(from)
	}
	return err
}

// What the fake says of the stack's data disk.
func (self *CloudWorldAdapter) DataDisk(ctx context.Context, stack *sidecar.CloudStackResources) (*sidecar.CloudDataDisk, error) {
	disks, ok := self.inner.(sidecar.CloudMadeDiskDeleter)
	if !ok {
		return nil, errors.New("the fake tells of no disk")
	}
	var disk *sidecar.CloudDataDisk
	err := self.do("disk", stack.StackId, func() error {
		var err error
		disk, err = disks.DataDisk(ctx, stack)
		return err
	})
	return disk, err
}

// Deletes the data disk alone, by its own id.
func (self *CloudWorldAdapter) DeleteDataDisk(ctx context.Context, stack *sidecar.CloudStackResources, diskId string) error {
	disks, ok := self.inner.(sidecar.CloudMadeDiskDeleter)
	if !ok {
		return errors.New("the fake deletes no disk alone")
	}
	return self.do("delete_disk", stack.StackId, func() error {
		return disks.DeleteDataDisk(ctx, stack, diskId)
	})
}

// The device's cloud keychain namespace (the file's comment).
type cloudWorldSecrets struct {
	stateLock sync.Mutex
	values    map[string][]byte
}

// A copy of the value under name.
func (self *cloudWorldSecrets) Get(name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.values[name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return slices.Clone(value), nil
}

// Keeps a copy of value under name.
func (self *cloudWorldSecrets) Put(name string, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.values[name] = slices.Clone(value)
	return nil
}

// Takes name away.
func (self *cloudWorldSecrets) Delete(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.values, name)
	return nil
}

// The names starting with prefix, sorted.
func (self *cloudWorldSecrets) List(prefix string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for name := range self.values {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// The stack records beside the device (the file's comment): each stack's newest record and its version, a write
// refused CLOUD_CONFLICT unless made on the version its read saw, and every write kept for the oracle.
type CloudWorldStacks struct {
	stateLock sync.Mutex
	records   map[sidecar.Id][]byte
	versions  map[sidecar.Id]uint64
	// the version each read handed out saw
	reads   map[*sidecar.CloudStackRead]uint64
	written []*sidecar.CloudStackRecord
}

// An empty store.
func newCloudWorldStacks() *CloudWorldStacks {
	return &CloudWorldStacks{records: map[sidecar.Id][]byte{}, versions: map[sidecar.Id]uint64{}, reads: map[*sidecar.CloudStackRead]uint64{}}
}

// A record decoded from its bytes, nil for none.
func cloudWorldRecord(data []byte) (*sidecar.CloudStackRecord, error) {
	if data == nil {
		return nil, nil
	}
	record := &sidecar.CloudStackRecord{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, err
	}
	return record, nil
}

// The stack's newest record, and the version a write on it must find.
func (self *CloudWorldStacks) Read(ctx context.Context, stackId sidecar.Id) (*sidecar.CloudStackRead, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	record, err := cloudWorldRecord(self.records[stackId])
	if err != nil {
		return nil, err
	}
	read := &sidecar.CloudStackRead{StackId: stackId, Record: record}
	self.reads[read] = self.versions[stackId]
	return read, nil
}

// Writes record on the version read saw, CLOUD_CONFLICT where another write landed after it; nil removes it.
func (self *CloudWorldStacks) Write(ctx context.Context, read *sidecar.CloudStackRead, record *sidecar.CloudStackRecord) (*sidecar.CloudStackRead, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	version, ok := self.reads[read]
	if !ok || version != self.versions[read.StackId] {
		return nil, &sidecar.CloudError{Code: sidecar.CloudCodeConflict, Reason: "another write landed after the read"}
	}
	var data []byte
	if record != nil {
		if record.StackId != read.StackId {
			return nil, errors.New("a record names another stack")
		}
		var err error
		if data, err = json.Marshal(record); err != nil {
			return nil, err
		}
	}
	self.versions[read.StackId] = version + 1
	if data == nil {
		delete(self.records, read.StackId)
	} else {
		self.records[read.StackId] = data
		kept, err := cloudWorldRecord(data)
		if err != nil {
			return nil, err
		}
		self.written = append(self.written, kept)
	}
	written, err := cloudWorldRecord(data)
	if err != nil {
		return nil, err
	}
	next := &sidecar.CloudStackRead{StackId: read.StackId, Record: written}
	self.reads[next] = version + 1
	return next, nil
}

// The newest record of stackId, nil where none stands.
func (self *CloudWorldStacks) Record(stackId sidecar.Id) *sidecar.CloudStackRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	record, _ := cloudWorldRecord(self.records[stackId])
	return record
}

// The stacks a record stands for.
func (self *CloudWorldStacks) StackIds() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stackIds := []sidecar.Id{}
	for stackId := range self.records {
		stackIds = append(stackIds, stackId)
	}
	return stackIds
}

// Every record written, in order, removals left out.
func (self *CloudWorldStacks) Written() []*sidecar.CloudStackRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	written := []*sidecar.CloudStackRecord{}
	for _, record := range self.written {
		data, _ := json.Marshal(record)
		copied, _ := cloudWorldRecord(data)
		written = append(written, copied)
	}
	return written
}
