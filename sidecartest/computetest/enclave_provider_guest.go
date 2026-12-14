//go:build !js

// FakeEnclaveGuest, what boots in one of FakeEnclaveProvider's VMs (CTEST-M14-02; DESIGN-COMPUTE §11.3, §11.5, §11.7): the
// VM as the software in it sees it, and, where the test gives no software of its own (FakeEnclaveBoot), a stand-in of
// the measured init that takes §11.7's steps 4, 5 and 8 in process.
//
// What the software sees, whichever it is:
//
//	inputs    B and the per-VM token as the host handed them, with anything the host added beside them (HostInputs),
//	          and the launch data its own report shows (LaunchData); under setup over SSH none of them, its image taking
//	          nothing from the host, and B, the payload and the secret s only over the setup session
//	evidence  Quote: its own quote or report on 64 bytes it chooses (EPC-2), of the machine and launch it booted on
//	register  ExtendRegister: RTMR3, or an SVSM vTPM's PCR (Vtpm), where the form measures at run time
//	access    the provider's own services while they run, its SSH server and its agent, the SSH keys installed, and
//	          whatever the provider's API let in later (LateAccess); StopProviderServices ends them, after which nothing
//	          the provider's customer asks reaches in
//
// The stand-in init (step 4) refuses any host input beside B, checks B against the launch data where set and the
// payload against B's root hash where the image is the provider's, and makes the incarnation's keys, from the fake's
// seed; under setup over SSH it first refuses any installed key but the one that logged in and any late access, then
// stops the provider's services and removes the one-use key. A check that fails powers the VM off, its provider
// reporting it stopped (FakeEnclaveProvider.Failure). Evidence (step 5) answers each nonce once, its report data
// ur-enclave-v1's, s appended under setup over SSH; Provision (step 8) opens the bundle sealed to P and erases P; and
// EvidenceResult is the EVIDENCE call's answer with the role's health, up once provisioned. It enrolls nowhere and
// serves no overlay: that is the real guest's (ENC-M14-10, ENC-M14-15).
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"

	sevabi "github.com/google/go-sev-guest/abi"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The measured init refused to go on: a host input beside B, a B or payload other than its launch's or B's own, a key
	// or way in beside the one-use key.
	ErrFakeEnclaveBootRefused = errors.New("computetest: the guest's init refused")
	// Nothing in the guest answers evidence yet: no init is up, or the software a test gave serves none.
	ErrFakeEnclaveNoEvidence = errors.New("computetest: nothing in the guest answers evidence")
	// A nonce of another size, or one the guest has answered: each is answered once.
	ErrFakeEnclaveNonce = errors.New("computetest: the guest answers no such nonce")
	// A provisioning bundle that does not open, or a second one.
	ErrFakeEnclaveProvision = errors.New("computetest: the guest takes no such bundle")
)

// A later way into a running guest a provider's API could give its customer (§11.3): identifiers.
type FakeEnclaveLateAccessKind string

const (
	FakeEnclaveLateKey     FakeEnclaveLateAccessKind = "key"
	FakeEnclaveLateConsole FakeEnclaveLateAccessKind = "console"
	FakeEnclaveLateCommand FakeEnclaveLateAccessKind = "command"
)

// One late way in the provider's API gave: the key in SSH's wire form, or the command.
type FakeEnclaveLateAccess struct {
	Kind FakeEnclaveLateAccessKind
	Data []byte
}

// The provider image's own access services, while they run: identifiers.
const (
	FakeEnclaveServiceSsh   = "ssh"
	FakeEnclaveServiceAgent = "agent"
)

// A guest's quote or report as its TEE answered it.
type FakeGuestQuote struct {
	// tdx or snp.
	Cpu string
	// The quote's or report's bytes.
	Evidence []byte
	// SEV-SNP's certificate table; nil on TDX.
	CertificateTable []byte
}

// The incarnation's private keys, the stand-in's.
type FakeEnclaveGuestKeys struct {
	// P, nil once the bundle was opened and P erased.
	Provisioning hpke.PrivateKey
	SshHost      ed25519.PrivateKey
	// The incarnation's identity key, a double key like any sidecar's; EnclavePublicKeys names it by its 32-byte hash
	// (§6.9's SigningKeyHash; QD-1736).
	Identity *bridge.SigningSeamKey
	Client   ed25519.PrivateKey
	Reader   hpke.PrivateKey
}

// See the file header.
type FakeEnclaveGuest struct {
	provider *FakeEnclaveProvider
	vm       *fakeEnclaveVm
	index    int
	ctx      context.Context
	cancel   context.CancelFunc
	// TDX's launch, or SEV-SNP's measurement and vTPM
	snpMeasurement [sevabi.MeasurementSize]byte
	launchData     []byte
	vtpm           *FakeVtpm
	setup          *fakeSetupServer

	stateLock sync.Mutex
	tdx       *FakeTdxMeasurements
	bootstrap []byte
	secret    []byte
	// the stand-in's
	up             bool
	keys           *FakeEnclaveGuestKeys
	publicKeys     *protocol.EnclavePublicKeys
	nonces         map[string]bool
	bundle         *protocol.EnclaveProvisionBundle
	unhealthy      bool
	setupStatement *bridge.Signed
	// the provider image's access
	services  []string
	installed [][]byte
	late      []*FakeEnclaveLateAccess
	setupRan  bool
	// a test's software
	evidenceHandler func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error)
	bootErr         error
}

// vm's index-th boot: its launch, its provider image's services and the stand-in's init, so a guest that is returned has
// booted, or refused and says why (Failure).
func newFakeEnclaveGuest(provider *FakeEnclaveProvider, vm *fakeEnclaveVm, index int) (*FakeEnclaveGuest, error) {
	self := &FakeEnclaveGuest{
		provider:  provider,
		vm:        vm,
		index:     index,
		bootstrap: slices.Clone(vm.bootstrap),
		nonces:    map[string]bool{},
	}
	self.ctx, self.cancel = context.WithCancel(provider.ctx)
	if err := self.launch(); err != nil {
		self.end()
		return nil, err
	}
	if provider.boot == nil && provider.form != FakeEnclaveFormSetupSsh {
		self.bootErr = self.bootStandIn()
	}
	return self, nil
}

// The VM's launch and the provider image's own acts at boot: its measurements and launch data, its SVSM's vTPM, the
// register it extends with B, and under setup over SSH its one-time installation and its SSH server.
func (self *FakeEnclaveGuest) launch() error {
	provider, vm := self.provider, self.vm
	if provider.form == FakeEnclaveFormLaunchData {
		self.launchData = slices.Clone(vm.spec.BootstrapSha256)
	}
	if provider.cpu == sidecar.ComputePolicyCpuTdx {
		self.tdx = provider.tdxMeasurements(vm.spec.ImageVersion)
	} else {
		self.snpMeasurement = provider.tee.SnpImage(provider.measuredImage(vm.spec.ImageVersion))
		if provider.registerMeasured() {
			args := &FakeVtpmArgs{
				Name:        fmt.Sprintf("%s boot %d", vm.id, self.index),
				Chip:        vm.machine,
				Family:      provider.settings.SnpFamily,
				Measurement: &self.snpMeasurement,
			}
			copy(args.HostData[:], self.launchData)
			vtpm, err := provider.tee.NewVtpm(args)
			if err != nil {
				return err
			}
			if err := vtpm.ExtendPcr(provider.settings.LaunchPcr, provider.vtpmImageEvent()); err != nil {
				return err
			}
			self.vtpm = vtpm
		}
	}
	switch provider.form {
	case FakeEnclaveFormRegister:
		// the provider's measured image, before it runs the bootstrap (§11.3)
		return self.ExtendRegister(sidecar.EnclaveBootstrapSha256(self.bootstrap))
	case FakeEnclaveFormSetupSsh:
		return self.installSetup()
	}
	return nil
}

// Once the VM runs: a test's software on a goroutine of its own, or the end of a guest whose init refused.
func (self *FakeEnclaveGuest) start() {
	if self.provider.boot != nil {
		if self.provider.form != FakeEnclaveFormSetupSsh {
			self.runBoot()
		}
		return
	}
	if err := self.BootErr(); err != nil {
		self.provider.fail(self, err)
	}
}

// Runs the test's software, whose refusal powers the VM off.
func (self *FakeEnclaveGuest) runBoot() {
	self.provider.goRun(func() {
		err := self.provider.boot(self.ctx, self)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.bootErr = err
		}()
		if errors.Is(err, ErrFakeEnclaveBootRefused) {
			self.provider.fail(self, err)
		}
	})
}

// The VM's end: its context, its setup server and everything in its memory.
func (self *FakeEnclaveGuest) end() {
	self.cancel()
	if self.setup != nil {
		self.setup.close()
	}
}

// Ends once the VM stops, is lost or deleted, or its provider closes.
func (self *FakeEnclaveGuest) Done() <-chan struct{} {
	return self.ctx.Done()
}

// ErrFakeEnclaveVmDown once the VM has ended, which answers and takes nothing from then on; nil before.
func (self *FakeEnclaveGuest) down() error {
	if self.ctx.Err() != nil {
		return fmt.Errorf("%w: %s", ErrFakeEnclaveVmDown, self.vm.id)
	}
	return nil
}

// The provider's id for the VM.
func (self *FakeEnclaveGuest) VmId() string {
	return self.vm.id
}

// The machine it runs on.
func (self *FakeEnclaveGuest) Machine() string {
	return self.vm.machine
}

// What its software's boot came to: a test's FakeEnclaveBoot's error once it returned, the stand-in's refusal; nil
// while it runs and where it passed.
func (self *FakeEnclaveGuest) BootErr() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.bootErr
}

// B as the host handed it, or, under setup over SSH, as the session copied it: nil before.
func (self *FakeEnclaveGuest) Bootstrap() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.bootstrap)
}

// The per-VM token the host handed beside B (§14.3), nil under setup over SSH, whose image takes nothing from the host:
// there the device copies it over the session (QD-1615), once ENC-M14-18 does.
func (self *FakeEnclaveGuest) VmToken() []byte {
	if self.provider.form == FakeEnclaveFormSetupSsh {
		return nil
	}
	return slices.Clone(self.vm.spec.VmToken)
}

// What the host handed beside B and the token: an SSH key or a boot script a miner added, which an init that reads
// nothing from the host but B refuses. None under setup over SSH, whose image takes nothing from the host.
func (self *FakeEnclaveGuest) HostInputs() []*FakeEnclaveHostInput {
	inputs := []*FakeEnclaveHostInput{}
	if self.provider.form == FakeEnclaveFormSetupSsh {
		return inputs
	}
	for _, input := range self.vm.hostInputs {
		inputs = append(inputs, &FakeEnclaveHostInput{Name: input.Name, Data: slices.Clone(input.Data)})
	}
	return inputs
}

// The launch data its own report shows, MRCONFIGID's first 32 bytes or HOST_DATA: nil where the provider sets none.
func (self *FakeEnclaveGuest) LaunchData() []byte {
	return slices.Clone(self.launchData)
}

// The image version it booted, or whose payload it runs.
func (self *FakeEnclaveGuest) Image() *FakeEnclaveImage {
	return self.vm.image
}

// The session's secret s under setup over SSH, once the payload ran and until the bundle erased it; nil otherwise.
func (self *FakeEnclaveGuest) SetupSecret() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.secret)
}

// The VM's SVSM vTPM, nil on TDX and where its form measures nothing at run time.
func (self *FakeEnclaveGuest) Vtpm() *FakeVtpm {
	return self.vtpm
}

// The guest's own quote or report on reportData (EPC-2), of its machine, launch and registers, with the VM's faults
// (FakeEnclaveProvider.SetFaults). ErrFakeEnclaveVmDown once the VM has ended.
func (self *FakeEnclaveGuest) Quote(reportData [64]byte) (*FakeGuestQuote, error) {
	if err := self.down(); err != nil {
		return nil, err
	}
	faults := self.provider.faultsOf(self.vm)
	if self.provider.cpu == sidecar.ComputePolicyCpuTdx {
		measurements := func() *FakeTdxMeasurements {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.tdx.Clone()
		}()
		args := &FakeTdxQuoteArgs{Platform: self.vm.machine, Measurements: measurements, ReportData: reportData, Faults: faults}
		copy(args.MrConfigId[:], self.launchData)
		quote, err := self.provider.tee.TdxQuote(args)
		if err != nil {
			return nil, err
		}
		return &FakeGuestQuote{Cpu: sidecar.ComputePolicyCpuTdx, Evidence: quote}, nil
	}
	args := &FakeSnpReportArgs{
		Chip:        self.vm.machine,
		Family:      self.provider.settings.SnpFamily,
		Measurement: &self.snpMeasurement,
		ReportData:  reportData,
		Faults:      faults,
	}
	copy(args.HostData[:], self.launchData)
	if self.vtpm != nil {
		args.Vmpl = self.provider.settings.SvsmGuestVmpl
	}
	report, err := self.provider.tee.SnpReport(args)
	if err != nil {
		return nil, err
	}
	return &FakeGuestQuote{Cpu: sidecar.ComputePolicyCpuSnp, Evidence: report.Report, CertificateTable: report.CertificateTable}, nil
}

// Extends the run-time register with event: RTMR3 with it as an event's data, or the vTPM's PCR with it as the digest
// (§11.3: "a PCR of an SVSM vTPM … with that SHA-256"). ErrFakeEnclaveInvalid where the VM has no register to extend.
func (self *FakeEnclaveGuest) ExtendRegister(event [sha256.Size]byte) error {
	if self.vtpm != nil {
		return self.vtpm.ExtendPcr(self.provider.settings.LaunchPcr, event)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.tdx == nil {
		return fmt.Errorf("%w: no register of %s to extend", ErrFakeEnclaveInvalid, self.vm.id)
	}
	self.tdx.ExtendRtmr3Event(event[:])
	return nil
}

// The SSH keys installed in it, each in SSH's wire form, in the order they were.
func (self *FakeEnclaveGuest) InstalledSshKeys() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	installed := [][]byte{}
	for _, key := range self.installed {
		installed = append(installed, slices.Clone(key))
	}
	return installed
}

// The enclave id the provider's channel installed beside the one-use key under setup over SSH, which its server's report
// binds (§11.7); zero under the other forms, which install none.
func (self *FakeEnclaveGuest) InstalledEnclaveId() sidecar.Id {
	if self.provider.form != FakeEnclaveFormSetupSsh {
		return sidecar.Id{}
	}
	return self.vm.spec.EnclaveId
}

// Removes an installed SSH key, in SSH's wire form.
func (self *FakeEnclaveGuest) RemoveSshKey(wireKey []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.installed = slices.DeleteFunc(self.installed, func(key []byte) bool { return bytes.Equal(key, wireKey) })
}

// The provider image's own access services that run: its setup SSH server and the agent its API reaches.
func (self *FakeEnclaveGuest) ProviderServices() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.services)
}

// Every late way in the provider's API gave, oldest first.
func (self *FakeEnclaveGuest) LateAccess() []*FakeEnclaveLateAccess {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	late := []*FakeEnclaveLateAccess{}
	for _, access := range self.late {
		late = append(late, &FakeEnclaveLateAccess{Kind: access.Kind, Data: slices.Clone(access.Data)})
	}
	return late
}

// Stops the provider image's SSH server, taking no new session, and its agent: the provider's API reaches in no more.
// Safe more than once.
func (self *FakeEnclaveGuest) StopProviderServices() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.services = nil
	}()
	if self.setup != nil {
		self.setup.stopAccepting()
	}
}

// One of the provider's API's late ways in, while its agent runs: a key is installed, and measured where the image
// measures its keys; ErrFakeEnclaveNoWayIn once the agent has stopped, or on an image that starts none.
func (self *FakeEnclaveGuest) takeLateAccess(kind FakeEnclaveLateAccessKind, data []byte) error {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !slices.Contains(self.services, FakeEnclaveServiceAgent) {
			return fmt.Errorf("%w: nothing in %s answers a %s", ErrFakeEnclaveNoWayIn, self.vm.id, kind)
		}
		self.late = append(self.late, &FakeEnclaveLateAccess{Kind: kind, Data: slices.Clone(data)})
		if kind == FakeEnclaveLateKey {
			self.installed = append(self.installed, slices.Clone(data))
		}
		return nil
	}()
	if err != nil || kind != FakeEnclaveLateKey || !self.provider.measureSetup {
		return err
	}
	return self.measureInstalled()
}

// The event a measuring image extends its register with at each install of a key: SHA-256 of the hash of the keys
// installed by then (AttestSshInstalledKeysSha256) and the enclave id, the fake's own reading, since §11.7 gives no
// bytes. A removal extends nothing, so the register tells what was installed.
func FakeEnclaveInstalledEvent(installed [][]byte, enclaveId sidecar.Id) ([sha256.Size]byte, error) {
	installedSha256, err := sidecar.AttestSshInstalledKeysSha256(installed)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append(installedSha256[:], enclaveId[:]...)), nil
}

// Extends the register with the keys installed now and the enclave id.
func (self *FakeEnclaveGuest) measureInstalled() error {
	event, err := FakeEnclaveInstalledEvent(self.InstalledSshKeys(), self.vm.spec.EnclaveId)
	if err != nil {
		return err
	}
	return self.ExtendRegister(event)
}

// The provider image's boot under setup over SSH: its channel installs the one-use key and the enclave id once, before
// its SSH server starts, and measures them where it does; then its SSH server and agent run.
func (self *FakeEnclaveGuest) installSetup() error {
	wireKey, err := fakeSshWireKey(self.vm.spec.SetupSshPublicKey)
	if err != nil {
		return err
	}
	self.installed = [][]byte{wireKey}
	if self.provider.measureSetup {
		if err := self.measureInstalled(); err != nil {
			return err
		}
	}
	setup, err := newFakeSetupServer(self)
	if err != nil {
		return err
	}
	self.setup = setup
	self.services = []string{FakeEnclaveServiceSsh, FakeEnclaveServiceAgent}
	return nil
}

// A connection to the VM's setup SSH server.
func (self *FakeEnclaveGuest) dialSetup(ctx context.Context) (net.Conn, error) {
	if self.setup == nil {
		return nil, fmt.Errorf("%w: %s has no setup server", ErrFakeHostUnserved, self.vm.id)
	}
	return self.setup.dial(ctx)
}

// The stand-in's step 4 under the first three forms.
func (self *FakeEnclaveGuest) bootStandIn() error {
	if inputs := self.HostInputs(); 0 < len(inputs) {
		return fmt.Errorf("%w: the host added %q beside B", ErrFakeEnclaveBootRefused, inputs[0].Name)
	}
	bootstrap := self.Bootstrap()
	if launchData := self.LaunchData(); launchData != nil {
		if bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap); !bytes.Equal(bootstrapSha256[:], launchData) {
			return fmt.Errorf("%w: B is not the launch data's", ErrFakeEnclaveBootRefused)
		}
	}
	// the first form's payload is the measured image itself
	checkPayload := self.provider.form != FakeEnclaveFormImage
	return self.makeKeys(bootstrap, self.vm.image.Payload, checkPayload, nil)
}

// Takes B, its payload and the secret, checks the payload against B's root hash where asked, and makes the keys.
func (self *FakeEnclaveGuest) makeKeys(bootstrap []byte, payload []byte, checkPayload bool, secret []byte) error {
	parsed, err := sidecar.ParseEnclaveBootstrap(bootstrap, self.provider.settings.Formats)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFakeEnclaveBootRefused, err)
	}
	if payloadSha256 := sha256.Sum256(payload); checkPayload && !bytes.Equal(parsed.GetPayloadRootSha256(), payloadSha256[:]) {
		return fmt.Errorf("%w: the payload is not B's", ErrFakeEnclaveBootRefused)
	}
	label := fmt.Sprintf("enclave keys %s boot %d ", self.vm.id, self.index)
	ed25519Key := func(name string) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(fakeBytes(self.provider.seed, label+name, ed25519.SeedSize))
	}
	xWingKey := func(name string) (hpke.PrivateKey, error) {
		return hpke.MLKEM768X25519().DeriveKeyPair(fakeBytes(self.provider.seed, label+name, 32))
	}
	provisioning, err := xWingKey("provisioning")
	if err != nil {
		return err
	}
	reader, err := xWingKey("reader")
	if err != nil {
		return err
	}
	identity, err := bridge.TestSigningKeyFromSeed(fakeBytes(self.provider.seed, label+"identity", bridge.SigningSeedByteCount))
	if err != nil {
		return err
	}
	keys := &FakeEnclaveGuestKeys{
		Provisioning: provisioning,
		SshHost:      ed25519Key("ssh host"),
		Identity:     identity,
		Client:       ed25519Key("client"),
		Reader:       reader,
	}
	identityKeySha256 := bridge.SigningKeyHash(identity.PublicKey())
	publicKeys := &protocol.EnclavePublicKeys{
		ProvisioningPublicKey: provisioning.PublicKey().Bytes(),
		SshHostPublicKey:      keys.SshHost.Public().(ed25519.PublicKey),
		IdentityPublicKey:     identityKeySha256[:],
		ClientPublicKey:       keys.Client.Public().(ed25519.PublicKey),
		ReaderPublicKey:       reader.PublicKey().Bytes(),
	}
	if _, err := sidecar.EnclavePublicKeysSha256(publicKeys); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bootstrap = slices.Clone(bootstrap)
	self.secret = slices.Clone(secret)
	self.keys = keys
	self.publicKeys = publicKeys
	self.up = true
	return nil
}

// The payload's start over a verified setup session that logged in with wireKey: the stand-in's lockdown and step 4, or
// a test's software, which finds B and s on the guest and locks the VM down itself. Once a boot, and
// ErrFakeEnclaveVmDown once the VM has ended.
func (self *FakeEnclaveGuest) runSetup(wireKey []byte, bootstrap []byte, payload []byte, secret []byte) error {
	if err := self.down(); err != nil {
		return err
	}
	again := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		again := self.setupRan
		self.setupRan = true
		return again
	}()
	if again {
		return fmt.Errorf("%w: a payload runs here already", ErrFakeEnclaveBootRefused)
	}
	if self.provider.boot != nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.bootstrap = slices.Clone(bootstrap)
			self.secret = slices.Clone(secret)
		}()
		self.runBoot()
		return nil
	}
	if len(secret) != sha256.Size {
		return fmt.Errorf("%w: a secret of %d bytes", ErrFakeEnclaveBootRefused, len(secret))
	}
	parsed, err := sidecar.ParseEnclaveBootstrap(bootstrap, self.provider.settings.Formats)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFakeEnclaveBootRefused, err)
	}
	if !bytes.Equal(parsed.GetEnclaveId(), self.vm.spec.EnclaveId[:]) {
		return fmt.Errorf("%w: B names another enclave than the one installed", ErrFakeEnclaveBootRefused)
	}
	if installed := self.InstalledSshKeys(); len(installed) != 1 || !bytes.Equal(installed[0], wireKey) {
		return fmt.Errorf("%w: %d keys installed, where the one-use key alone is", ErrFakeEnclaveBootRefused, len(installed))
	}
	if late := self.LateAccess(); 0 < len(late) {
		return fmt.Errorf("%w: the provider gave a %s", ErrFakeEnclaveBootRefused, late[0].Kind)
	}
	// nothing the provider's customer asks reaches in from here on, and only then are there keys
	self.StopProviderServices()
	self.RemoveSshKey(wireKey)
	return self.makeKeys(bootstrap, payload, true, secret)
}

// Serves the provider's evidence calls with handler: a test's software's.
func (self *FakeEnclaveGuest) ServeEvidence(handler func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.evidenceHandler = handler
}

// The stand-in's public keys, as its evidence binds them; nil before its init is up.
func (self *FakeEnclaveGuest) PublicKeys() *protocol.EnclavePublicKeys {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.publicKeys == nil {
		return nil
	}
	return proto.Clone(self.publicKeys).(*protocol.EnclavePublicKeys)
}

// The stand-in's private keys, for a test that acts as the incarnation; nil before its init is up.
func (self *FakeEnclaveGuest) PrivateKeys() *FakeEnclaveGuestKeys {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.keys == nil {
		return nil
	}
	copied := *self.keys
	return &copied
}

// The incarnation's setup statement, which it returns with its evidence from now on (§11.7).
func (self *FakeEnclaveGuest) SetSetupStatement(statement *bridge.Signed) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.setupStatement = statement
}

// Step 5's answer to nonce: a test's software's, or the stand-in's, its quote or report on ur-enclave-v1's report data
// and its public keys, each nonce answered once; what its software refused with where it did, and ErrFakeEnclaveVmDown
// once the VM has ended. It waits while the provider holds attesting.
func (self *FakeEnclaveGuest) Evidence(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	if err := self.provider.holds.wait(ctx, self.ctx, protocol.EnclaveState_ENCLAVE_STATE_ATTESTING); err != nil {
		return nil, err
	}
	handler := func() func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.evidenceHandler
	}()
	if handler != nil {
		if err := self.down(); err != nil {
			return nil, err
		}
		return handler(ctx, nonce)
	}
	var bootstrap, secret []byte
	var publicKeys *protocol.EnclavePublicKeys
	var statement *bridge.Signed
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case !self.up && self.bootErr != nil:
			return self.bootErr
		case !self.up:
			return ErrFakeEnclaveNoEvidence
		case len(nonce) != self.provider.settings.Formats.NonceByteCount:
			return fmt.Errorf("%w: %d bytes", ErrFakeEnclaveNonce, len(nonce))
		case self.nonces[string(nonce)]:
			return fmt.Errorf("%w: answered already", ErrFakeEnclaveNonce)
		}
		self.nonces[string(nonce)] = true
		bootstrap, secret, statement = self.bootstrap, self.secret, self.setupStatement
		publicKeys = proto.Clone(self.publicKeys).(*protocol.EnclavePublicKeys)
		return nil
	}()
	if err != nil {
		return nil, err
	}
	keysSha256, err := sidecar.EnclavePublicKeysSha256(publicKeys)
	if err != nil {
		return nil, err
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	reportData, err := sidecar.AttestReportDataEnclave(nonce, bootstrapSha256[:], keysSha256[:], secret)
	if err != nil {
		return nil, err
	}
	quote, err := self.Quote(reportData)
	if err != nil {
		return nil, err
	}
	return &protocol.EnclaveEvidenceAnswer{Evidence: quote.Evidence, Keys: publicKeys, SetupStatement: statement}, nil
}

// Step 8's opening of the bundle sealed to P: kept for a test to read, P and s erased, and the role healthy from then
// on. A bundle that does not open, and a second one, are ErrFakeEnclaveProvision, and any once the VM has ended is
// ErrFakeEnclaveVmDown. It waits while the provider holds provisioned.
func (self *FakeEnclaveGuest) Provision(ctx context.Context, sealed []byte) error {
	if err := self.provider.holds.wait(ctx, self.ctx, protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED); err != nil {
		return err
	}
	if err := self.down(); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.up {
		return ErrFakeEnclaveNoEvidence
	}
	if self.keys.Provisioning == nil {
		return fmt.Errorf("%w: P is erased", ErrFakeEnclaveProvision)
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(self.bootstrap, self.provider.settings.Formats)
	if err != nil {
		return err
	}
	binding, err := sidecar.NewEnclaveBundleBinding(bootstrap, self.bootstrap)
	if err != nil {
		return err
	}
	bundle, err := sidecar.OpenEnclaveProvisionBundle(self.keys.Provisioning, sealed, binding, self.provider.settings.Formats)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFakeEnclaveProvision, err)
	}
	self.bundle = bundle
	self.keys.Provisioning = nil
	self.secret = nil
	return nil
}

// The bundle the stand-in opened, nil before it did.
func (self *FakeEnclaveGuest) Provisioned() *protocol.EnclaveProvisionBundle {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.bundle == nil {
		return nil
	}
	return proto.Clone(self.bundle).(*protocol.EnclaveProvisionBundle)
}

// Whether the stand-in's role is healthy, true unless a test says otherwise: an indexer's mail receiver and search, an
// agents' enclave's Harness and cards (§11.6's Ready).
func (self *FakeEnclaveGuest) SetHealthy(healthy bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unhealthy = !healthy
}

// Whether the stand-in's role is ready: provisioned, healthy, and joining not held.
func (self *FakeEnclaveGuest) Ready() bool {
	held := self.provider.holds.held(protocol.EnclaveState_ENCLAVE_STATE_JOINING)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !held && self.bundle != nil && !self.unhealthy && self.ctx.Err() == nil
}

// Each attach's evidence (§12.6): the guest's quote or report on ur-enclave-session-v1's report data, nonce and the SSH
// session's exchange hash, which `ur ssh-server` answers itself.
func (self *FakeEnclaveGuest) SessionEvidence(nonce []byte, exchangeHash []byte) (*FakeGuestQuote, error) {
	reportData, err := sidecar.AttestReportDataEnclaveSession(nonce, exchangeHash)
	if err != nil {
		return nil, err
	}
	return self.Quote(reportData)
}

// The EVIDENCE call's answer on nonce (§11.10): the evidence, B, and the role's health.
func (self *FakeEnclaveGuest) EvidenceResult(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceResult, error) {
	answer, err := self.Evidence(ctx, nonce)
	if err != nil {
		return nil, err
	}
	bootstrapBytes := self.Bootstrap()
	bootstrap, err := sidecar.ParseEnclaveBootstrap(bootstrapBytes, self.provider.settings.Formats)
	if err != nil {
		return nil, err
	}
	ready := self.Ready()
	result := &protocol.EnclaveEvidenceResult{Answer: answer, Bootstrap: bootstrapBytes}
	if bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		result.MailReceiverUp, result.SearchUp = ready, ready
	} else {
		result.HarnessServing, result.CardsTakenOver = ready, ready
	}
	return result, nil
}
