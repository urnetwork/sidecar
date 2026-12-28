//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The cloud world's enclaves (DESIGN-COMPUTE §11.3, §11.7's steps in the person's own cloud; D-ENC-19, D-ENC-20; owner
// decision 817; FS-145; STORAGE-814 T71's held part, QD-1880 item b): a CloudWorld whose settings name
// CloudWorldEnclaves makes and admits enclaves in the person's own cloud through the real wizard, provider and guest,
// with a fake TEE in place of the cloud's confidential hardware.
//
//	device    the world's device verifies an incarnation's evidence with an EnclaveVerifier of its own over the
//	          caller's ATTEST front door and policy (CloudWorldEnclaves; the policy stands in for the device's
//	          PolicyCurrent, whose production release key no test policy is signed by) and against the image's signed
//	          release, read and checked as in production but for whose keys signed it, admits it through an
//	          EnclaveAdmitter over its own follower's verified state, and its wizard takes the CloudEnclaveProvider
//	          over both, so B, the nonce, Verify, Admit with bit 4, the settings sealed to P and the designation are
//	          the product's. Each verification's outcome goes to the world's support log (CloudWorld.EnclaveOutcomes),
//	          a refusal's line being the alarm the person's device raises
//	guest     a VM the wizard made for an enclave kind boots as the real cloud guest, sidecar.EnclaveGuestCloud: its
//	          launch (B, the nonce and the invite) read from FakeCloud's metadata, its keys drawn, its quote the
//	          world's CloudFakeTee's for that stack, its framed evidence on the serial console (FakeCloud.AppendConsole)
//	          before it enrolls, its enrollment the VM's own TestSidecar's with the invite and the attested keys,
//	          after which the boot line goes to the console, and the ENCLAVE_SETTINGS server attached to that
//	          Sidecar, which follows the network's log like a host so its overlay Hello can verify the device. A
//	          Google Cloud VM has a Shielded VM's vTPM where the caller gives one (CloudWorldEnclaves.Vtpm), which the
//	          guest binds its keys into and quotes beside its report
//	stand-ins the host firewall's kernel (an nft system in memory that lists back the table it applied), the data
//	          disk's mount and the join, ENC-M14-15's enclave mode, each recorded (CloudWorldEnclaveVm) and nothing
//	          more; the TEE, whose quote or report is the CloudFakeTee's (fault/fs145.go's is computetest's
//	          FakeTeeEvidence under test roots the policy pins)
//
// The wizard of such a world is kept from the first call on, as ur daemon keeps each hosted Sidecar's (cli's
// urCloudWizardCache), since an enclave's verified pass, its filed admission and its sealed settings live in the
// wizard's memory alone (cloud_enclave_create.go): a create pending "admission" goes on in the next call. A world
// without CloudWorldEnclaves has no enclave provider.
//
// A VM the wizard deletes alone, after a refusal, or with its stack, or stops, ends: its guest's boot is cancelled and
// its Sidecar closed. One it restarts ends too, and the stack's VM boots a new guest on its new boot values. An image
// update's second VM boots a guest of its own beside the first's, whose data disk mounts only once the disk is on it.
//
// The network's `enclaves` feature (DESIGN-COMPUTE §16.6, QD-1672) must be one the process implements, or every log
// refuses the admission. This build registers none, so a caller adds it under sidecar_testhooks
// (sidecar.AddAuthFeaturesImplementedForTest) before the world is made, and the world's network has it from its first
// head; where it does not, the world turns it on with a base.

package sidecartest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/google/go-tpm/tpm2/transport"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The TEE an enclave VM of the world boots in: its quote or report on reportData, for the VM of cloud's stack. A fake's,
// never a cloud's: it says what the confidential hardware under that VM would sign.
type CloudFakeTee interface {
	Quote(ctx context.Context, cloud string, stackId sidecar.Id, reportData [64]byte) (*sidecar.EnclaveGuestQuote, error)
}

// What a world's enclaves verify and boot under (the file's comment).
type CloudWorldEnclaves struct {
	// The TEE the VMs boot in. Required.
	Tee CloudFakeTee
	// ATTEST's front door the device's enclave verifier takes, its own: its pass cache shared with no other reader.
	// Required.
	Attest *sidecar.AttestVerifier
	// The newest verified policy, which the verifier, B's image and the admission's not_after read. Required.
	Policy func() (*sidecar.ComputePolicy, error)
	// What the device holds the evidence to beside the policy (sidecar's cloud_enclave_release.go): where it reads the
	// image's signed release and Google's endorsements, the keys the release is checked under in place of the built-in
	// ones, and the vendors' collateral past any cache. Required.
	Release     sidecar.CloudEnclaveReleaseSource
	ReleaseKeys *releasesig.Keys
	Collateral  *sidecar.AttestCollateralClient
	// The vTPM of a Google Cloud VM as its boot left it, asked once for each VM; nil gives every VM none, as a TDX
	// VM's evidence needs none.
	Vtpm func(stackId sidecar.Id) (transport.TPM, error)
}

// The tun interface the guest's host firewall names, as the image's unit sets it.
const cloudWorldEnclaveTun = "ur-ur"

// One enclave VM the world booted, as its guest and the stand-ins saw it. Read-only once returned.
type CloudWorldEnclaveVm struct {
	Cloud   string
	StackId sidecar.Id
	// The VM's name at its cloud.
	Name string
	// The sidecar the guest drew and enrolled, zero before it enrolled.
	SidecarId sidecar.Id
	// Whether the guest's settings server took its bundle, its data disk was mounted and it joined.
	SettingsTaken bool
	Mounted       bool
	Joined        bool
	// Whether the VM ended: deleted, its stack deleted, or the world closed.
	Ended bool
	// The boot's error, once it ended; nil while it runs, and nil where it joined.
	BootErr error
}

// One VM of a stack.
type cloudWorldVmKey struct {
	stackId sidecar.Id
	name    string
}

// One enclave VM's guest in the world.
type cloudWorldEnclaveGuest struct {
	cloud   string
	stackId sidecar.Id
	name    string
	vm      *TestSidecar
	cancel  context.CancelFunc
	// closed once the guest enrolled and wrote its boot line, or its boot ended first
	enrolled chan struct{}
	// closed once the boot returned
	done chan struct{}

	stateLock sync.Mutex
	sidecarId sidecar.Id
	server    *sidecar.EnclaveSettingsServer
	// the VM's follower of the network's log, nil before it enrolled
	follower *sidecar.ConfigClient
	mounted  bool
	joined   bool
	ended    bool
	bootErr  error
	// the settings server's and the follower's removal
	removals []func()
}

// The view a test reads.
func (self *cloudWorldEnclaveGuest) view() *CloudWorldEnclaveVm {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	view := &CloudWorldEnclaveVm{
		Cloud: self.cloud, StackId: self.stackId, Name: self.name, SidecarId: self.sidecarId, Mounted: self.mounted, Joined: self.joined,
		Ended: self.ended, BootErr: self.bootErr,
	}
	if self.server != nil {
		view.SettingsTaken = self.server.Taken()
	}
	return view
}

// Ends the guest: its boot cancelled and waited for, its server and follower removed, its Sidecar closed. Safe to call
// again.
func (self *cloudWorldEnclaveGuest) end() {
	self.stateLock.Lock()
	if self.ended {
		self.stateLock.Unlock()
		return
	}
	self.ended = true
	removals := self.removals
	self.removals = nil
	self.stateLock.Unlock()
	self.cancel()
	<-self.done
	for _, remove := range removals {
		remove()
	}
	self.vm.Close()
}

// The world's enclave state (NewCloudWorld fills it where the settings name enclaves).
type cloudWorldEnclaveState struct {
	settings *CloudWorldEnclaves
	provider *sidecar.CloudEnclaveProvider
	// what the provider is made of, again at each start of the daemon (CloudWorld.DropWizard)
	providerArgs *sidecar.CloudEnclaveProviderArgs
	supportLog   *cloudWorldSupportLog
	guests       map[cloudWorldVmKey]*cloudWorldEnclaveGuest
}

// The support log the device's enclave verifier writes to: each event's code, in order.
type cloudWorldSupportLog struct {
	stateLock sync.Mutex
	codes     []sidecar.SupportLogCode
}

// Keeps code.
func (self *cloudWorldSupportLog) Event(code sidecar.SupportLogCode, fields ...sidecar.SupportLogField) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.codes = append(self.codes, code)
}

// Every code so far.
func (self *cloudWorldSupportLog) events() []sidecar.SupportLogCode {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.SupportLogCode{}, self.codes...)
}

// The device's verifier, admitter and provider, and the network's enclaves feature on (QD-1672: on from a network's
// creation, which the fixture's genesis predates).
func (self *CloudWorld) startEnclaves(enclaves *CloudWorldEnclaves) {
	self.t.Helper()
	if enclaves.Tee == nil || enclaves.Attest == nil || enclaves.Policy == nil || enclaves.Release == nil ||
		enclaves.ReleaseKeys == nil || enclaves.Collateral == nil {
		self.t.Fatal("the world's enclaves need a TEE, an attestation verifier, a policy, a release with its keys, and collateral")
	}
	state := &cloudWorldEnclaveState{settings: enclaves, supportLog: &cloudWorldSupportLog{}, guests: map[cloudWorldVmKey]*cloudWorldEnclaveGuest{}}
	device := self.Host.Sidecar.Sidecar()
	verifier, err := sidecar.NewEnclaveVerifier(&sidecar.EnclaveVerifierArgs{
		Attest: enclaves.Attest, Policy: enclaves.Policy, Clock: self.net.Clock(), SupportLog: state.supportLog,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	follower := self.Host.follower
	admitter, err := sidecar.NewEnclaveAdmitter(&sidecar.EnclaveAdmitterArgs{Sidecar: device, State: func() (*sidecar.ConfigState, error) {
		state := follower.State()
		if state == nil {
			return nil, errors.New("the device's follower holds no verified state")
		}
		return state, nil
	}})
	if err != nil {
		self.t.Fatal(err)
	}
	providerArgs := &sidecar.CloudEnclaveProviderArgs{
		Sidecar: device, Verifier: verifier, Admitter: admitter, Policy: enclaves.Policy, Settings: self.cloudSettings.Enclave,
		Release: enclaves.Release, ReleaseKeys: enclaves.ReleaseKeys, Collateral: enclaves.Collateral, Clock: self.net.Clock(),
		// some of the wizard's machines can't pass yet by what they are; the world's TEE gives each a sound report or quote,
		// which is judged against the release as any
		ReleaseMissing: func(cloud string) string { return "" },
	}
	state.provider, err = sidecar.NewCloudEnclaveProvider(providerArgs)
	if err != nil {
		self.t.Fatal(err)
	}
	state.providerArgs = providerArgs
	self.enclaves = state
	// a network a release implementing the feature created has it on from its first head; another turns it on with a base
	admission := self.world.Admission()
	if current := admission.State(); current == nil || !current.AuthFeatureOn(sidecar.AuthFeatureEnclaves) {
		admission.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureEnclaves)})
	}
	self.world.Settle()
}

// Whether the world makes and admits enclaves.
func (self *CloudWorld) Enclaves() bool {
	return self.enclaves != nil
}

// Every support log event the device's enclave verifier wrote, oldest first: enclave.evidence_verified for a pass,
// enclave.evidence_refused for a refusal. Empty in a world without enclaves.
func (self *CloudWorld) EnclaveOutcomes() []sidecar.SupportLogCode {
	if self.enclaves == nil {
		return nil
	}
	return self.enclaves.supportLog.events()
}

// The enclave VM that has the stack's data disk as its guest left it, nil where none booted.
func (self *CloudWorld) EnclaveVm(stackId sidecar.Id) *CloudWorldEnclaveVm {
	guest := self.enclaveDiskGuest(stackId)
	if guest == nil {
		return nil
	}
	return guest.view()
}

// The guest of the VM that has the stack's data disk, or of the stack's one VM once the cloud deleted the stack.
func (self *CloudWorld) enclaveDiskGuest(stackId sidecar.Id) *cloudWorldEnclaveGuest {
	guests := self.enclaveGuests(stackId)
	for _, guest := range guests {
		if self.clouds[guest.cloud].DiskVm(stackId) == guest.name {
			return guest
		}
	}
	if 0 < len(guests) {
		return guests[len(guests)-1]
	}
	return nil
}

// Every guest of the stack's VMs, by their names, which an image update's numbers order.
func (self *CloudWorld) enclaveGuests(stackId sidecar.Id) []*cloudWorldEnclaveGuest {
	guests := []*cloudWorldEnclaveGuest{}
	if self.enclaves == nil {
		return guests
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key, guest := range self.enclaves.guests {
		if key.stackId == stackId {
			guests = append(guests, guest)
		}
	}
	slices.SortFunc(guests, func(a *cloudWorldEnclaveGuest, b *cloudWorldEnclaveGuest) int {
		return cmp.Or(cmp.Compare(len(a.name), len(b.name)), strings.Compare(a.name, b.name))
	})
	return guests
}

// Every enclave VM of the stack as its guest left it, the first and each an image update made after it.
func (self *CloudWorld) EnclaveVms(stackId sidecar.Id) []*CloudWorldEnclaveVm {
	views := []*CloudWorldEnclaveVm{}
	for _, guest := range self.enclaveGuests(stackId) {
		views = append(views, guest.view())
	}
	return views
}

// Whether the VM resources name booted a guest that runs.
func (self *CloudWorld) enclaveVmBooted(resources *sidecar.CloudStackResources) bool {
	if self.enclaves == nil {
		return false
	}
	self.stateLock.Lock()
	guest := self.enclaves.guests[cloudWorldVmKey{stackId: resources.StackId, name: resources.Names["instance"]}]
	self.stateLock.Unlock()
	return guest != nil && !guest.view().Ended
}

// Waits, giving up the baton, until the guest of the enclave VM that has the stack's data disk ended its boot, joined or
// failed, and answers the VM as it left it; ctx's end stops the wait.
func (self *CloudWorld) AwaitEnclaveBoot(ctx context.Context, stackId sidecar.Id) (*CloudWorldEnclaveVm, error) {
	if self.enclaves == nil {
		return nil, errors.New("the world makes no enclave")
	}
	guest := self.enclaveDiskGuest(stackId)
	if guest == nil {
		return nil, fmt.Errorf("no enclave VM of stack %s booted", stackId)
	}
	var err error
	self.net.Barriers().Blocking(func() {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-guest.done:
		}
	})
	if err != nil {
		return nil, err
	}
	return guest.view(), nil
}

// The wizard's provider, nil in a world without enclaves.
func (self *CloudWorld) enclaveProvider() *sidecar.CloudEnclaveProvider {
	if self.enclaves == nil {
		return nil
	}
	return self.enclaves.provider
}

// The guest's launch, as the VM's metadata service gives it: what FakeCloud's metadata holds for the stack now.
type cloudWorldEnclaveLaunch struct {
	cloud   string
	stackId sidecar.Id
	fake    *FakeCloud
}

// See sidecar.EnclaveCloudLaunchSource.
func (self *cloudWorldEnclaveLaunch) ReadCloudLaunch(ctx context.Context) (*sidecar.EnclaveCloudLaunch, error) {
	bootstrap, nonce, ok := self.fake.EnclaveMetadata(self.stackId)
	if !ok {
		return nil, fmt.Errorf("%w: the VM's metadata holds no enclave launch", sidecar.ErrEnclaveBootRefused)
	}
	invite, ok := self.fake.Invite(self.stackId)
	if !ok || invite == "" {
		return nil, fmt.Errorf("%w: the VM's metadata holds no invite", sidecar.ErrEnclaveBootRefused)
	}
	return &sidecar.EnclaveCloudLaunch{Cloud: self.cloud, Bootstrap: bootstrap, Nonce: nonce, Invite: invite}, nil
}

// The guest's TEE: the world's, for this VM.
type cloudWorldEnclaveQuoter struct {
	tee     CloudFakeTee
	cloud   string
	stackId sidecar.Id
}

// See sidecar.EnclaveGuestQuoter.
func (self *cloudWorldEnclaveQuoter) Quote(ctx context.Context, reportData [64]byte) (*sidecar.EnclaveGuestQuote, error) {
	return self.tee.Quote(ctx, self.cloud, self.stackId, reportData)
}

// The host firewall's kernel in memory: it applies a script whole and lists back the table it created, as nft would
// read it back.
type cloudWorldFirewall struct {
	stateLock sync.Mutex
	listing   string
}

// See sidecar.EnclaveFirewallSystem: the script's table, past its create and delete lines.
func (self *cloudWorldFirewall) Apply(ctx context.Context, script string) error {
	lines := strings.SplitN(script, "\n", 3)
	if len(lines) != 3 {
		return errors.New("a firewall script with no table")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listing = lines[2]
	return nil
}

// See sidecar.EnclaveFirewallSystem.
func (self *cloudWorldFirewall) List(ctx context.Context, family string, table string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listing == "" {
		return "", sidecar.ErrEnclaveFirewallAbsent
	}
	return self.listing, nil
}

// The VM of cloud's enclave stack boots as the cloud guest (the file's comment): a Sidecar of its own, its guest's boot
// running until it joins or ends, answered once the guest enrolled and wrote its boot line, or with the boot's error
// where it ended before.
func (self *CloudWorld) bootEnclaveVm(cloud string, stackId sidecar.Id) (*TestSidecar, error) {
	fake := self.clouds[cloud]
	key := cloudWorldVmKey{stackId: stackId, name: fake.NewestVm(stackId)}
	self.stateLock.Lock()
	self.vmCount += 1
	name := fmt.Sprintf("vm%d", self.vmCount)
	self.stateLock.Unlock()
	vm, err := self.net.StartSidecar(name, nil)
	if err != nil {
		return nil, err
	}
	waitCtx, waitCancel := context.WithTimeout(self.net.Context(), self.settings.EnrollTimeout)
	defer waitCancel()
	if err := vm.AwaitState(waitCtx, sidecar.SidecarStateUnenrolled); err != nil {
		vm.Close()
		return nil, err
	}
	bootCtx, cancel := context.WithCancel(self.net.Context())
	guest := &cloudWorldEnclaveGuest{
		cloud: cloud, stackId: stackId, name: key.name, vm: vm, cancel: cancel, enrolled: make(chan struct{}), done: make(chan struct{}),
	}
	var enrolledOnce sync.Once
	markEnrolled := func() {
		enrolledOnce.Do(func() { close(guest.enrolled) })
	}
	var vtpm transport.TPM
	if self.enclaves.settings.Vtpm != nil && cloud == sidecar.CloudGcp {
		if vtpm, err = self.enclaves.settings.Vtpm(stackId); err != nil {
			cancel()
			vm.Close()
			return nil, err
		}
	}
	boot, err := sidecar.NewEnclaveGuestCloud(&sidecar.EnclaveGuestCloudArgs{
		GcpVtpm:      vtpm,
		Launch:       &cloudWorldEnclaveLaunch{cloud: cloud, stackId: stackId, fake: fake},
		Quoter:       &cloudWorldEnclaveQuoter{tee: self.enclaves.settings.Tee, cloud: cloud, stackId: stackId},
		Firewall:     sidecar.NewEnclaveHostFirewall(&sidecar.EnclaveHostFirewallArgs{System: &cloudWorldFirewall{}}),
		TunInterface: cloudWorldEnclaveTun,
		Console: func(framed []byte) error {
			return fake.AppendConsole(stackId, framed)
		},
		Enroll: func(ctx context.Context, credential *sidecar.SidecarEnrollCredential) error {
			err := self.enrollEnclaveVm(ctx, guest, credential)
			if err == nil {
				markEnrolled()
			}
			return err
		},
		Serve: func(ctx context.Context, server *sidecar.EnclaveSettingsServer) error {
			remove, err := vm.Sidecar().AddComponent(server)
			if err != nil {
				return err
			}
			guest.stateLock.Lock()
			defer guest.stateLock.Unlock()
			guest.server = server
			guest.removals = append(guest.removals, remove)
			return nil
		},
		MountDataDisk: func(ctx context.Context, bootstrap *protocol.EnclaveBootstrap) error {
			if fake.DiskVm(stackId) != key.name {
				return errors.New("the VM has no data disk to mount")
			}
			guest.stateLock.Lock()
			defer guest.stateLock.Unlock()
			guest.mounted = true
			return nil
		},
		Join: func(ctx context.Context, joined *sidecar.EnclaveGuestJoined) error {
			guest.stateLock.Lock()
			defer guest.stateLock.Unlock()
			if joined.SidecarId != guest.sidecarId {
				return errors.New("the join names another sidecar than the one the guest enrolled")
			}
			guest.joined = true
			return nil
		},
		Clock: self.net.Clock(),
	})
	if err != nil {
		cancel()
		vm.Close()
		return nil, err
	}
	self.stateLock.Lock()
	if old := self.enclaves.guests[key]; old != nil {
		self.stateLock.Unlock()
		cancel()
		vm.Close()
		return nil, fmt.Errorf("stack %s's enclave VM %s booted already", stackId, key.name)
	}
	self.enclaves.guests[key] = guest
	self.vms[stackId] = vm
	self.stateLock.Unlock()
	go func() {
		defer close(guest.done)
		err := boot.Boot(bootCtx)
		guest.stateLock.Lock()
		guest.bootErr = err
		guest.stateLock.Unlock()
		markEnrolled()
	}()
	select {
	case <-guest.enrolled:
	case <-waitCtx.Done():
		return nil, fmt.Errorf("the enclave VM did not enroll: %w", waitCtx.Err())
	}
	if view := guest.view(); view.SidecarId == (sidecar.Id{}) {
		return nil, fmt.Errorf("the enclave VM did not enroll: %v", view.BootErr)
	}
	return vm, nil
}

// The guest's enrollment (EnclaveGuestCloudArgs.Enroll): the VM's Sidecar enrolls with the invite and the attested
// keys, kept as Enroll keeps a plain VM's, then follows the log and writes its boot line, its sidecar id and safety
// number, to the console.
func (self *CloudWorld) enrollEnclaveVm(ctx context.Context, guest *cloudWorldEnclaveGuest, credential *sidecar.SidecarEnrollCredential) error {
	vm := guest.vm
	attestedId := sidecar.Id{}
	if credential.AttestedKeys != nil {
		attestedId = credential.AttestedKeys.SidecarId
	}
	handle := cloudWorldInviteHandle(credential.AuthKey)
	enrollCtx, cancel := context.WithTimeout(ctx, self.settings.EnrollTimeout)
	defer cancel()
	at := self.net.Clock().Now()
	enrollErr := vm.EnrollWith(enrollCtx, credential)
	if enrollErr == nil {
		enrollErr = vm.AwaitState(enrollCtx, sidecar.SidecarStateOnline)
	}
	enrollment := &CloudWorldEnrollment{Sequence: self.next(), Cloud: guest.cloud, StackId: guest.stackId, Invite: handle, At: at, Refused: true}
	identity := vm.Sidecar().Identity()
	if enrollErr == nil && identity != nil && identity.SidecarId == attestedId {
		enrollment.SidecarId, enrollment.Refused = identity.SidecarId, false
	}
	self.stateLock.Lock()
	self.enrollments = append(self.enrollments, enrollment)
	self.stateLock.Unlock()
	if enrollment.Refused {
		if enrollErr == nil {
			enrollErr = errors.New("the enclave VM enrolled as another sidecar than the attested one")
		}
		return enrollErr
	}
	guest.stateLock.Lock()
	guest.sidecarId = identity.SidecarId
	guest.stateLock.Unlock()
	if err := self.followEnclaveVm(guest); err != nil {
		return err
	}
	anchor, err := vm.Sidecar().Anchor()
	if err != nil {
		return err
	}
	// the number the VM's start computes (cli/cloud_boot.go), over its identity key's hash
	safety, err := sidecar.SafetyNumber(anchor.GenesisSha256, bridge.SigningKeyHash(identity.IdentityPublicKey))
	if err != nil {
		return err
	}
	return self.clouds[guest.cloud].Boot(guest.stackId, identity.SidecarId, safety)
}

// The VM's Sidecar follows the network's log and installs its follower's authority, as a host's does (Fs98World's
// AddHost), so its overlay Hello verifies the device that sends its settings.
func (self *CloudWorld) followEnclaveVm(guest *cloudWorldEnclaveGuest) error {
	admission := self.world.admission
	clientSettings := sidecar.DefaultConfigClientSettings()
	clientSettings.Log = sidecar.NewNoopLogger()
	clientSettings.LogSettings = admissionLogSettings()
	follower, err := sidecar.NewConfigClient(admission.ctx, &sidecar.ConfigClientArgs{
		NetworkId:    admission.networkId,
		GenesisChain: admission.genesisChain,
		Projection:   admission.projection(),
		Heads:        admission.heads,
		Clock:        admission.clock,
		Settings:     clientSettings,
	})
	if err != nil {
		return err
	}
	restore := guest.vm.Sidecar().InstallAuthority(follower.Authority())
	guest.stateLock.Lock()
	defer guest.stateLock.Unlock()
	guest.follower = follower
	guest.removals = append(guest.removals, restore, follower.Close)
	return nil
}

// Catches the enclave VMs' followers up with what every reader applied.
func (self *CloudWorld) catchUpEnclaveVms() {
	if self.enclaves == nil {
		return
	}
	self.stateLock.Lock()
	guests := []*cloudWorldEnclaveGuest{}
	for _, guest := range self.enclaves.guests {
		guests = append(guests, guest)
	}
	self.stateLock.Unlock()
	admission := self.world.admission
	for _, guest := range guests {
		guest.stateLock.Lock()
		follower, ended := guest.follower, guest.ended
		guest.stateLock.Unlock()
		if follower == nil || ended {
			continue
		}
		if _, err := follower.WaitFor(admission.ctx, admission.applied); err != nil {
			self.t.Fatalf("enclave VM %s's follower at %d: %v", guest.vm.Name, admission.applied, err)
		}
	}
}

// Ends the enclave VM resources name, where one booted, or every one of the stack's where they name none.
func (self *CloudWorld) endEnclaveVm(resources *sidecar.CloudStackResources) {
	for _, guest := range self.enclaveGuests(resources.StackId) {
		if name := resources.Names["instance"]; name != "" && name != guest.name {
			continue
		}
		self.stateLock.Lock()
		if self.vms[guest.stackId] == guest.vm {
			delete(self.vms, guest.stackId)
		}
		self.stateLock.Unlock()
		guest.end()
	}
}

// Ends the enclave VM resources name and forgets it, so the same VM boots another guest.
func (self *CloudWorld) dropEnclaveVm(resources *sidecar.CloudStackResources) {
	if self.enclaves == nil {
		return
	}
	self.endEnclaveVm(resources)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.enclaves.guests, cloudWorldVmKey{stackId: resources.StackId, name: resources.Names["instance"]})
}

// Ends every enclave VM.
func (self *CloudWorld) endEnclaveVms() {
	if self.enclaves == nil {
		return
	}
	self.stateLock.Lock()
	stackIds := []sidecar.Id{}
	for key := range self.enclaves.guests {
		stackIds = append(stackIds, key.stackId)
	}
	self.stateLock.Unlock()
	for _, stackId := range stackIds {
		self.endEnclaveVm(&sidecar.CloudStackResources{StackId: stackId})
	}
}
