//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The first usable path of an enclave in the person's own cloud (STORAGE-814's T71 over T65's wizard): a control
// session's confirmed cloud.create of an enclave kind on a fake Google Cloud, through the daemon's dispatch on a real
// Sidecar, to its evidence verified, its admission with bit 4, its settings sealed to P and taken once by the guest's
// own settings server, and the indexer enclave's designation. The VM is the test's: when the wizard makes it, its console
// carries the boot line of the sidecar it enrolled as and the synthetic TDX world's evidence for the B and nonce the
// wizard wrote to its metadata, under keys whose P the guest's server holds. No evidence here comes from a cloud.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	cryptorand "crypto/rand"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An enclave fixture with explicit authority for the network indexer's tags.
type testCloudEnclaveMinter struct {
	*testCloudMinter
}

// Simulates the tagged mint only after the wizard supplies the persisted enclave id.
func (self *testCloudEnclaveMinter) MintCloudIndexerInvite(ctx context.Context, lifetime time.Duration, enclaveId Id) (*AuthKey, error) {
	if enclaveId == (Id{}) {
		return nil, errors.New("no enclave id")
	}
	return self.MintCloudInvite(ctx, lifetime)
}

// The first path's world: the cloud enclave world's device (its admitter over the enclave net, its verifier over the
// TDX world) hosted by a daemon, the wizard on it over a fake cloud whose VM boots as the enrolled sidecar.
type testCloudEnclaveDaemonWorld struct {
	*testCloudEnclaveWorld
	t         *testing.T
	rpc       *testCloudDaemonWorld
	transport *testCloudDaemonTransport
	adapter   *testCloudAdapter
	minter    *testCloudEnclaveMinter
	stacks    CloudStackStore
	files     *EnclaveSettingsStore
	keyring   *CloudKeyring
	clock     *testCloudClock
	takes     *testEnclaveSettingsTakes
	clientId  Id
	approvals *testApprovalWorld

	stateLock sync.Mutex
	wizard    *CloudWizard
	// the guest's settings server, made when the VM boots
	server *EnclaveSettingsServer
	// where set, the VM's evidence answers this nonce in place of its metadata's
	otherNonce []byte
	// what the incarnation answers the next calls with, before its settings server hears one
	refusals []error
	calls    int
	// the member's record of the enclave as this device wrote it, and what the next appends answer
	entries   []*RecordReadEntry
	appendErr error
	// answers the calls about the storage on its disk, nil for an enclave that has none
	store func(ctx context.Context, verified *CloudEnclaveVerified, messageType protocol.MessageType, body []byte) ([]byte, error)
}

// The world of an enclave of role (the type's comment).
func newTestCloudEnclaveDaemonWorld(t *testing.T, role protocol.EnclaveRole) *testCloudEnclaveDaemonWorld {
	t.Helper()
	return newTestCloudEnclaveDaemonWorldOn(t, newTestCloudEnclaveWorld(t, role))
}

// newTestCloudEnclaveDaemonWorld's over cloud.
func newTestCloudEnclaveDaemonWorldOn(t *testing.T, cloud *testCloudEnclaveWorld) *testCloudEnclaveDaemonWorld {
	t.Helper()
	sidecar := cloud.admit.sidecar
	identity := sidecar.currentIdentity()
	func() {
		sidecar.stateLock.Lock()
		defer sidecar.stateLock.Unlock()
		networkId := identity.NetworkId
		sidecar.networkId = &networkId
	}()
	// the genesis the enrolled sidecar's safety number was taken over, the provider's anchor too
	if err := persistSidecarAnchor(sidecar.currentCoreSecrets(), &SidecarAnchor{GenesisSha256: bytes.Repeat([]byte{0x5a}, 32), Source: SidecarAnchorFirstUse}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sidecar.InstallConfigKeys(&testConfigKeys{key: testConfigSealKey(1)}))
	binding, err := VerifySidecarIdentityBinding(cloud.record.Binding)
	if err != nil {
		t.Fatal(err)
	}
	enrolledId := cloud.enrolled.SidecarId
	transport := &testCloudDaemonTransport{delta: cloud.admit.delta, identities: map[string]*sidecarIdentityReply{
		enrolledId.String(): {
			SidecarId: &enrolledId, IdentityPublicKey: cloud.record.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, Status: "active",
			Binding: cloud.record.Binding, Bindings: [][]byte{cloud.record.Binding},
		},
	}}
	api, err := newSidecarApi(sidecar.settings, transport, sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-cloud-enclave-tests")
	sidecar.sidecarApi = api

	world := &testCloudEnclaveDaemonWorld{
		testCloudEnclaveWorld: cloud,
		t:                     t,
		transport:             transport,
		adapter:               newTestCloudAdapter(CloudGcp),
		minter:                &testCloudEnclaveMinter{testCloudMinter: &testCloudMinter{}},
		clock:                 &testCloudClock{now: sidecar.clock.Now()},
		takes:                 &testEnclaveSettingsTakes{},
		clientId:              binding.ClientId,
	}
	world.approvals = newTestApprovalWorld(t)
	world.approvals.gate.cloudCreateLookup = sidecar.cloudCreateLookup
	t.Cleanup(sidecar.InstallGate(&testCloudApprovalGate{world: world.approvals}))
	world.adapter.vmSidecarId, world.adapter.vmSafety = enrolledId, cloud.enrolled.SafetyNumber
	world.adapter.enclaveConsole = world.boot
	// the world's evidence is a TD quote's
	world.adapter.machineType = "c3-standard-4"

	memberId, vaultId := cloud.admit.device.memberId, testConfigId("the member's vault")
	vault := newTestEnclaveVault()
	vault.writer = identity.SidecarId
	authority := &testMemberConfigAuthority{
		members: map[Id]Id{identity.SidecarId: memberId}, consented: map[Id]bool{identity.SidecarId: true},
		approvalCapable: map[Id]bool{identity.SidecarId: true}, enclaves: map[Id]bool{}, vaults: map[Id]Id{memberId: vaultId},
	}
	world.stacks, err = NewCloudVaultStackStore(&CloudVaultStackStoreArgs{
		Self:      sidecar.cloudWizardSidecarId,
		Authority: func() (MemberHarnessConfigAuthority, error) { return authority, nil },
		Vault: func(repoId Id) MemberHarnessConfigVault {
			if repoId != vaultId {
				return nil
			}
			return vault
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.files, err = NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{
		Self:      sidecar.cloudWizardSidecarId,
		Authority: func() (MemberHarnessConfigAuthority, error) { return authority, nil },
		Vault: func(repoId Id) MemberHarnessConfigVault {
			if repoId != vaultId {
				return nil
			}
			return &testCloudEnclaveFiles{testEnclaveVault: vault}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.keyring, err = NewCloudKeyring(&CloudKeyringArgs{Secrets: sidecar.currentCoreSecrets(), Now: world.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	world.rebuild(t)

	daemon := newDispatchTestDaemon(t)
	if err := daemon.AddSidecar(identity.NetworkId, withTestRuns(t, sidecar, identity.NetworkId)); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonCloudMethods(&DaemonCloudBackends{Wizard: func(*Sidecar) (*CloudWizard, error) { return world.currentWizard(), nil }}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	world.rpc = &testCloudDaemonWorld{daemon: daemon}
	return world
}

// The wizard again, as a restarted daemon builds it: the stack records stand, nothing in memory does.
func (self *testCloudEnclaveDaemonWorld) rebuild(t *testing.T) {
	t.Helper()
	wizard, err := NewCloudWizard(&CloudWizardArgs{
		Sidecar: self.admit.sidecar, Adapters: map[string]CloudAdapter{CloudGcp: self.adapter}, Stacks: self.stacks, Keyring: self.keyring,
		Credentials: NewCloudCredentialStore(self.admit.sidecar.currentCoreSecrets()), Minter: self.minter,
		Enclaves: self.provider, EnclaveFiles: self.files, EnclaveRecord: self.enclaveRecord(t), EnclaveCall: self.call,
		Now: self.clock.Now, Wait: self.clock.Wait,
	})
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	wizard.enclaveDisclosure = func(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) {
		return &ComputeDisclosureVerdict{Id: id, Asks: true, Version: 1, Covered: true, Acknowledged: 1, Scope: ComputeDisclosureScopePerson}, nil
	}
	// this world's Sidecar has no config state, from which the network's tiers are read
	wizard.enclaveTier = func(context.Context, string, string) (ModelTier, error) { return ModelTierEnterprise, nil }
	self.wizard = wizard
}

// The wizard the daemon's methods run on.
func (self *testCloudEnclaveDaemonWorld) currentWizard() *CloudWizard {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.wizard
}

// The VM's first boot after its boot line: the guest draws its provisioning key, serves ENCLAVE_SETTINGS over it for the
// B its metadata holds, and frames the TDX world's evidence for the metadata's nonce onto the console.
func (self *testCloudEnclaveDaemonWorld) boot(args *CloudCreateArgs) []byte {
	t := self.t
	seed := make([]byte, 32)
	cryptorand.Read(seed)
	provisioningKey, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	keys := proto.Clone(self.verify.keys).(*protocol.EnclavePublicKeys)
	keys.ProvisioningPublicKey = provisioningKey.PublicKey().Bytes()
	open, err := NewEnclaveSettingsOpener(seed, args.Bootstrap, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewEnclaveSettingsServer(&EnclaveSettingsServerArgs{
		Bootstrap: args.Bootstrap, SidecarId: self.enrolled.SidecarId, Open: open, Take: self.takes.take,
	})
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.server = server
	nonce := args.Nonce
	if self.otherNonce != nil {
		nonce = self.otherNonce
	}
	return self.framed(t, nonce, args.Bootstrap, keys)
}

// The overlay call to the verified incarnation: into the guest's settings server as from this device, B's maker, once
// the incarnation is the enrolled sidecar and its client.
func (self *testCloudEnclaveDaemonWorld) call(ctx context.Context, verified *CloudEnclaveVerified) (CloudEnclaveCall, error) {
	if verified.SidecarId != self.enrolled.SidecarId || verified.ClientId != self.clientId {
		return nil, errors.New("not the enrolled sidecar's client")
	}
	self.stateLock.Lock()
	server := self.server
	self.stateLock.Unlock()
	maker := &SubprotocolPeerIdentity{SidecarId: self.admit.sidecar.currentIdentity().SidecarId, Admission: &AclSidecar{}}
	return func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
		refusal := func() error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls++
			if len(self.refusals) == 0 {
				return nil
			}
			next := self.refusals[0]
			self.refusals = self.refusals[1:]
			return next
		}()
		if refusal != nil {
			return nil, refusal
		}
		if self.store != nil && (messageType == protocol.MessageType_ENCLAVE_STORE_LOOK || messageType == protocol.MessageType_ENCLAVE_STORE_OPEN) {
			return self.store(ctx, verified, messageType, body)
		}
		return server.handle(ctx, &SubprotocolRequest{Peer: maker, MessageType: messageType, Body: body})
	}, nil
}

// The create params of an enclave of kind on gcp.
func testCloudEnclaveCreateParams(kind string) *DaemonCloudCreateParams {
	params := &DaemonCloudCreateParams{CloudCreateParams: *testCloudCreateParams()}
	params.Plan.Kind = kind
	return params
}

// Every statement the device posted, decoded, oldest first.
func (self *testCloudEnclaveDaemonWorld) posted(t *testing.T) []*bridge.Signed {
	t.Helper()
	signed := []*bridge.Signed{}
	for _, post := range self.admit.delta.postsSoFar() {
		statement := &bridge.Signed{}
		if err := proto.Unmarshal(post, statement); err != nil {
			t.Fatal(err)
		}
		signed = append(signed, statement)
	}
	return signed
}

// The network takes the SidecarAdmit the device posted, as the log would at its entry.
func (self *testCloudEnclaveDaemonWorld) logAdmission(t *testing.T, signed *bridge.Signed) *protocol.SidecarAdmit {
	t.Helper()
	admit := &protocol.SidecarAdmit{}
	if err := proto.Unmarshal(signed.GetBody(), admit); err != nil {
		t.Fatal(err)
	}
	admit.Header, admit.NetworkId = self.admit.net.header(), self.admit.net.networkId.Bytes()
	self.admit.net.mustPost(self.admit.device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	return admit
}

// The first path: a confirmed cloud.create of an enclave makes B for the cloud and the nonce, writes both to the VM's
// metadata beside the invite, reads the boot line, verifies the identity and the evidence, and files the admission with
// bit 4 (bit 3 beside it for an agents' enclave), answering pending until the network takes it; nothing is sent to the
// VM before. The resumed create then sends the settings sealed to the verified P, which the guest takes once, with the
// genesis anchor and verified head and no auth key, and designates the indexer enclave by its enclave_id at network
// scope. No call reaches compute (D-BAL-16).
func TestCloudDaemonCreateEnclaveToAdmissionAndSettings(t *testing.T) {
	for _, role := range []protocol.EnclaveRole{protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS} {
		world := newTestCloudEnclaveDaemonWorld(t, role)
		kind := CloudKindIndexerEnclave
		if role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
			kind = CloudKindAgentsEnclave
		}
		identity := world.admit.sidecar.currentIdentity()
		created := &CloudCreateResult{}
		if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(kind), true, created); rpcErr != nil {
			t.Fatalf("%s: cloud.create: %+v", role, rpcErr)
		}
		record := created.Record
		if created.Pending != "admission" || record.Step != CloudStepEvidence || record.EnclaveId == nil || len(record.Nonce) != 32 ||
			record.SidecarId == nil || *record.SidecarId != world.enrolled.SidecarId || world.adapter.count("create") != 1 {
			t.Fatalf("%s: the first call: %+v, %+v", role, created, record)
		}
		if created.Label != ComputeLabelA1 || created.Holder != "Google Cloud" {
			t.Errorf("%s: verified, the create answers the label %q by %q", role, created.Label, created.Holder)
		}
		bootstrap, err := ParseEnclaveBootstrap(record.Bootstrap, DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		if bootstrap.GetCloud() != EnclaveProviderGcp || bootstrap.GetBrokerUrl() != "" || bootstrap.GetRole() != role ||
			bootstrap.GetIncarnation() != 1 || !bytes.Equal(bootstrap.GetEnclaveId(), record.EnclaveId.Bytes()) ||
			!bytes.Equal(bootstrap.GetSidecarId(), identity.SidecarId.Bytes()) || !bytes.Equal(bootstrap.GetNetworkId(), identity.NetworkId.Bytes()) {
			t.Fatalf("%s: B %v", role, bootstrap)
		}
		if len(world.adapter.created) != 1 || !bytes.Equal(world.adapter.created[0].Bootstrap, record.Bootstrap) ||
			!bytes.Equal(world.adapter.created[0].Nonce, record.Nonce) {
			t.Fatalf("%s: the VM's metadata held another B or nonce", role)
		}
		posts := world.posted(t)
		if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT || len(world.takes.seen()) != 0 {
			t.Fatalf("%s: %d posts and %d takes before the admission took effect", role, len(posts), len(world.takes.seen()))
		}
		admit := world.logAdmission(t, posts[0])
		capabilities := configCapabilityPersistentDisk
		if role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
			capabilities |= configCapabilityEnclave
		}
		if !bytes.Equal(admit.GetSidecarId(), world.enrolled.SidecarId.Bytes()) || admit.GetCapabilities() != capabilities ||
			admit.GetNotAfter() != world.expiresMs || !bytes.Equal(admit.GetTagIds()[1], EnclaveIdTagAtom(*record.EnclaveId).Bytes()) {
			t.Fatalf("%s: the admission %v", role, admit)
		}

		resumed := &CloudCreateResult{}
		if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: &record.StackId}}, true, resumed); rpcErr != nil {
			t.Fatalf("%s: the resumed cloud.create: %+v", role, rpcErr)
		}
		if resumed.Pending != "" || resumed.Record.Step != CloudStepDesignate || world.adapter.count("create") != 1 || world.adapter.count("delete_vm") != 0 {
			t.Fatalf("%s: the resumed create: %+v", role, resumed)
		}
		state := world.admit.net.log.State()
		seen := world.takes.seen()
		if len(seen) != 1 || seen[0].GetAuthKey() != "" || !bytes.Equal(seen[0].GetGenesisSha256(), state.genesisChain[:]) ||
			!proto.Equal(seen[0].GetHead(), state.Pin()) || !bytes.Equal(seen[0].GetSidecarId(), world.enrolled.SidecarId.Bytes()) {
			t.Fatalf("%s: the takes %v", role, seen)
		}
		file, err := ParseEnclaveSettingsFile(seen[0].GetEnclaveSettings(), *record.EnclaveId, DefaultEnclaveSettings())
		if err != nil || file.Provider != CloudGcp || file.Shape != record.Shape || file.Role != cloudEnclaveSettingsRole(kind) {
			t.Fatalf("%s: the settings %+v: %v", role, file, err)
		}

		posts = world.posted(t)
		switch role {
		case protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
			if len(posts) != 2 || bridge.SignedType(posts[1].GetType()) != bridge.SignedType_SIGNED_INDEXER_SET {
				t.Fatalf("%s: posted %d statements", role, len(posts))
			}
			designation := &protocol.IndexerSet{}
			postedBody(t, posts[1], designation)
			if !bytes.Equal(designation.GetEnclaveId(), record.EnclaveId.Bytes()) || len(designation.GetSidecarId()) != 0 || designation.GetStore() ||
				designation.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || len(designation.GetSealedServices()) == 0 {
				t.Fatalf("%s: the designation %v", role, designation)
			}
		default:
			if len(posts) != 1 {
				t.Fatalf("%s: an agents' enclave was designated: %d posts", role, len(posts))
			}
		}
		read, err := world.files.Read(t.Context(), *record.EnclaveId)
		if err != nil || (read.File != nil) != (role == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS) {
			t.Fatalf("%s: the member's file: %+v, %v", role, read, err)
		}

		status := &CloudStackStatus{}
		if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudStatus, &DaemonCloudStackParams{StackId: record.StackId}, false, status); rpcErr != nil ||
			status.Record.Step != CloudStepDesignate || status.Vm == nil || status.Vm.State != "running" {
			t.Fatalf("%s: cloud.status: %+v, %+v", role, status, rpcErr)
		}
		if status.Label != ComputeLabelA1 || status.Holder != "Google Cloud" {
			t.Errorf("%s: the stack's card says %q by %q", role, status.Label, status.Holder)
		}
		for _, path := range world.transport.calledPaths() {
			if strings.Contains(path, "/compute") {
				t.Errorf("%s: the wizard called %s", role, path)
			}
		}
	}
}

// The incarnation reads its own admission from the network's log after this device has, and refuses the settings until
// then. The create sent them once and ended as failed, though the same bytes a moment later are taken. They go again now,
// and are taken once. A refusal of the bytes themselves ends the create at the first answer, and an incarnation that
// never takes them ends it when the time for them is over.
func TestCloudEnclaveCreateSendsTheSettingsUntilTheyAreTaken(t *testing.T) {
	notYet := &SubprotocolError{Code: protocol.ErrorCode_ERR_PERMISSION_DENIED}
	settings := DefaultCloudEnclaveSettings()
	never := int(settings.SettingsSendTimeout/settings.SettingsSendInterval) + 1
	for _, test := range []struct {
		refusals []error
		calls    int
		taken    bool
	}{
		{refusals: []error{notYet, errors.New("no session yet"), &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}}, calls: 4, taken: true},
		{refusals: []error{notYet, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}}, calls: 2},
		{refusals: slices.Repeat([]error{notYet}, never+1), calls: never},
	} {
		world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
		created := &CloudCreateResult{}
		if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindAgentsEnclave), true, created); rpcErr != nil || created.Pending != "admission" {
			t.Fatalf("cloud.create: %+v, %+v", created, rpcErr)
		}
		world.logAdmission(t, world.posted(t)[0])
		world.refusals = test.refusals
		started := world.clock.Now()
		resumed := &CloudCreateResult{}
		rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: &created.Record.StackId}}, true, resumed)
		if (rpcErr == nil) != test.taken || world.calls != test.calls || len(world.takes.seen()) != map[bool]int{false: 0, true: 1}[test.taken] {
			t.Fatalf("%d calls and %d takes, wanted %d calls and taken %t: %+v", world.calls, len(world.takes.seen()), test.calls, test.taken, rpcErr)
		}
		if waited := world.clock.Now().Sub(started); waited != time.Duration(test.calls-1)*settings.SettingsSendInterval {
			t.Fatalf("%d calls took %s", test.calls, waited)
		}
		if test.taken && resumed.Record.Step != CloudStepDesignate {
			t.Fatalf("the create ended at %+v", resumed.Record)
		}
	}
}

// Evidence that is not the VM's, here for another nonce than its metadata's, is refused CLOUD_EVIDENCE and deletes the
// VM with the empty data disk this start made, never the stack; nothing is admitted or sent, and the record stays before
// its evidence. What keeps the disk is cloud_enclave_refused_test.go's.
func TestCloudEnclaveCreateRefusedEvidenceDeletesTheVmAlone(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	world.otherNonce = bytes.Repeat([]byte{0x07}, 32)
	rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindIndexerEnclave), true, nil)
	if rpcErr == nil || !strings.Contains(rpcErr.Message, CloudCodeEvidence) {
		t.Fatalf("evidence for another nonce: %+v", rpcErr)
	}
	// the person reads which check refused it
	if want := "refused by the check " + AttestTeeCheckBinding + ":"; !strings.Contains(rpcErr.Message, want) {
		t.Fatalf("the refusal %q does not name its check, %q", rpcErr.Message, want)
	}
	if world.adapter.count("delete_vm") != 1 || world.adapter.count("delete_disk") != 1 || world.adapter.count("delete") != 0 || len(world.adapter.stacks) != 1 {
		t.Fatalf("the refusal deleted %d VMs, %d disks and %d stacks", world.adapter.count("delete_vm"), world.adapter.count("delete_disk"), world.adapter.count("delete"))
	}
	if len(world.posted(t)) != 0 || len(world.takes.seen()) != 0 {
		t.Fatal("a refused VM was admitted or provisioned")
	}
	for stackId := range world.adapter.stacks {
		read, err := world.stacks.Read(t.Context(), stackId)
		if err != nil || read.Record == nil || read.Record.Step != CloudStepEnroll {
			t.Fatalf("the record after the refusal: %+v, %v", read, err)
		}
	}
}

// A create whose evidence could not be read, here for a sign-in the cloud asks of this device again, keeps its VM and says
// what to do; going on with it checks the same VM and files its admission. The VM was deleted for it, with all the person
// had to do again.
func TestCloudEnclaveCreateGoesOnAfterAnUnreadConsole(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	params := testCloudEnclaveCreateParams(CloudKindIndexerEnclave)
	stackId := NewId()
	params.NewStackId = &stackId
	// the boot step's read is answered, the evidence step's is not
	world.adapter.consoleErrs = []error{nil, cloudRefusal(CloudCodeSignIn, "sign in again")}
	if _, err := world.currentWizard().Create(t.Context(), &params.CloudCreateParams); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatalf("a console this device may not read: %v", err)
	}
	read, err := world.stacks.Read(t.Context(), stackId)
	if err != nil || read.Record == nil || read.Record.Step != CloudStepEnroll || world.adapter.count("delete_vm") != 0 || len(world.posted(t)) != 0 {
		t.Fatalf("after it: %+v, %v, %d VMs deleted, %d posts", read, err, world.adapter.count("delete_vm"), len(world.posted(t)))
	}
	resumed, err := world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &stackId})
	if err != nil || resumed.Pending != "admission" || world.adapter.count("create") != 1 || world.adapter.count("delete_vm") != 0 || len(world.posted(t)) != 1 {
		t.Fatalf("gone on with: %+v, %v", resumed, err)
	}
}

// A create interrupted after its evidence does not resume on a wizard built again: the verifier spent the nonce, and
// an interrupted enclave provisioning is retried from the start (QD-1669). The resumed create refuses CLOUD_EVIDENCE,
// sending nothing and deleting nothing.
func TestCloudEnclaveCreateInterruptedAfterEvidenceDoesNotResume(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	created := &CloudCreateResult{}
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindIndexerEnclave), true, created); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	world.logAdmission(t, world.posted(t)[0])
	world.rebuild(t)
	rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: &created.Record.StackId}}, true, nil)
	if rpcErr == nil || !strings.Contains(rpcErr.Message, CloudCodeEvidence) {
		t.Fatalf("an interrupted create resumed: %+v", rpcErr)
	}
	if len(world.takes.seen()) != 0 || len(world.posted(t)) != 1 || world.adapter.count("delete_vm") != 0 {
		t.Fatal("an interrupted create sent settings, signed again or deleted its VM")
	}
}

// An enclave kind is made only where the adapter can delete its VM alone: one that cannot is refused before anything
// is planned into the vault or made.
func TestCloudEnclaveCreateNeedsAVmDeleter(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	wizard, err := NewCloudWizard(&CloudWizardArgs{
		Sidecar: world.admit.sidecar, Adapters: map[string]CloudAdapter{CloudGcp: &testCloudAdapterNoVmDelete{CloudAdapter: world.adapter}}, Stacks: world.stacks,
		Keyring: world.keyring, Credentials: NewCloudCredentialStore(world.admit.sidecar.currentCoreSecrets()), Minter: world.minter,
		Enclaves: world.provider, Now: world.clock.Now, Wait: world.clock.Wait,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wizard.Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindIndexerEnclave).CloudCreateParams); CloudErrorCode(err) != CloudCodeNotOffered {
		t.Fatalf("an adapter with no VM delete: %v", err)
	}
	if world.adapter.count("create") != 0 || world.minter.count() != 0 {
		t.Fatal("something was made")
	}
}

// The test adapter less its DeleteVm.
type testCloudAdapterNoVmDelete struct {
	CloudAdapter
}
