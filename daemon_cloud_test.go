//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The cloud wizard's control methods (STORAGE-814 T65): who may call them, and the first path through them, a control
// session's cloud.create on a fake cloud to the person's admission card, then on to the VM's designation, on a real
// Sidecar: its identity lookup, its admission approval and its designation act.

package sidecar

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The api the first path's Sidecar calls: identity lookups answered from its table, every other route to the delta
// api, and every path kept.
type testCloudDaemonTransport struct {
	delta *testDeltaApi

	stateLock  sync.Mutex
	identities map[string]*sidecarIdentityReply
	paths      []string
}

// The identity route from the table, the rest from the delta api.
func (self *testCloudDaemonTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	self.paths = append(self.paths, request.Method+" "+request.URL.Path)
	reply, identity := self.identities[strings.TrimPrefix(request.URL.Path, "/sidecar/identity/")]
	self.stateLock.Unlock()
	if !strings.HasPrefix(request.URL.Path, "/sidecar/identity/") {
		return self.delta.RoundTrip(request)
	}
	if !identity {
		return syntheticResponse(request, http.StatusNotFound, `{"error":"no such sidecar"}`, nil), nil
	}
	body, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	return syntheticResponse(request, http.StatusOK, string(body), nil), nil
}

// Every path called so far.
func (self *testCloudDaemonTransport) calledPaths() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.paths)
}

// The first path's world: the revocation tests' member device with its authority, a daemon hosting it, the wizard on
// it over a fake cloud whose VM enrolled with a real binding in the device's network.
type testCloudDaemonWorld struct {
	*revokeTestWorld
	daemon    *Daemon
	transport *testCloudDaemonTransport
	adapter   *testCloudAdapter
	minter    *testCloudMinter
	wizard    *CloudWizard
	vmId      Id
	vmSafety  string
	clock     *testCloudClock
	// the member's vault of stack records and who counts there
	vault     *testEnclaveVault
	authority *testMemberConfigAuthority
}

// The world (the type's comment).
func newTestCloudDaemonWorld(t *testing.T) *testCloudDaemonWorld {
	t.Helper()
	return newTestCloudDaemonWorldWith(t, func(world *testCloudDaemonWorld, keyring *CloudKeyring, credentials *CloudCredentialStore, now func() time.Time) map[string]CloudAdapter {
		adapter := newTestCloudAdapter(CloudGcp)
		adapter.vmSidecarId, adapter.vmSafety = world.vmId, world.vmSafety
		world.adapter = adapter
		return map[string]CloudAdapter{CloudGcp: adapter}
	})
}

// The world over the adapters the caller makes on the wizard's keyring, credential store and clock, once the VM's
// enrollment and safety number are in the world.
func newTestCloudDaemonWorldWith(t *testing.T, adapters func(world *testCloudDaemonWorld, keyring *CloudKeyring, credentials *CloudCredentialStore, now func() time.Time) map[string]CloudAdapter) *testCloudDaemonWorld {
	t.Helper()
	testStandInsOnly(t)
	revoke := newRevokeTestWorld(t)
	sidecar := revoke.sidecar
	identity := sidecar.currentIdentity()
	func() {
		sidecar.stateLock.Lock()
		defer sidecar.stateLock.Unlock()
		networkId := identity.NetworkId
		sidecar.networkId = &networkId
	}()
	genesis := countingBytes(1, sha256.Size)
	if err := persistSidecarAnchor(sidecar.currentCoreSecrets(), &SidecarAnchor{GenesisSha256: genesis, Source: SidecarAnchorFirstUse}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sidecar.InstallConfigKeys(&testConfigKeys{key: testConfigSealKey(1)}))

	// the VM's own enrollment: a first generation in this network, its keys its own
	vmId := testConfigId("the cloud VM's sidecar")
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: identity.NetworkId, SidecarId: vmId, ClientId: testConfigId("the cloud VM's client"), Generation: 1,
		IssuedAt: sidecar.clock.Now().UTC().Truncate(time.Second),
	}, countingBytes(0x61, bridge.SigningSeedByteCount), countingBytes(0x71, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		t.Fatal(err)
	}
	safety, err := SafetyNumber(genesis, binding.IdentityKeySha256())
	if err != nil {
		t.Fatal(err)
	}
	transport := &testCloudDaemonTransport{delta: revoke.deltaApi, identities: map[string]*sidecarIdentityReply{
		vmId.String(): {
			SidecarId: &vmId, IdentityPublicKey: binding.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, Status: "active",
			Binding: signed, Bindings: [][]byte{signed},
		},
	}}
	api, err := newSidecarApi(sidecar.settings, transport, sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-cloud-tests")
	sidecar.sidecarApi = api

	minter := &testCloudMinter{}
	vaultId := testConfigId("the member's vault")
	vault := newTestEnclaveVault()
	vault.writer = revoke.selfId
	authority := &testMemberConfigAuthority{
		members: map[Id]Id{revoke.selfId: revoke.memberId}, consented: map[Id]bool{revoke.selfId: true},
		approvalCapable: map[Id]bool{revoke.selfId: true}, enclaves: map[Id]bool{}, vaults: map[Id]Id{revoke.memberId: vaultId},
	}
	stacks, err := NewCloudVaultStackStore(&CloudVaultStackStoreArgs{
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
	clock := &testCloudClock{now: sidecar.clock.Now()}
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: sidecar.currentCoreSecrets(), Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	credentials := NewCloudCredentialStore(sidecar.currentCoreSecrets())
	world := &testCloudDaemonWorld{revokeTestWorld: revoke, transport: transport, minter: minter, vmId: vmId, vmSafety: safety, clock: clock, vault: vault, authority: authority}
	wizard, err := NewCloudWizard(&CloudWizardArgs{
		Sidecar: sidecar, Adapters: adapters(world, keyring, credentials, clock.Now), Stacks: stacks, Keyring: keyring,
		Credentials: credentials, Minter: minter, Now: clock.Now, Wait: clock.Wait,
	})
	if err != nil {
		t.Fatal(err)
	}
	daemon := newDispatchTestDaemon(t)
	if err := daemon.AddSidecar(identity.NetworkId, sidecar); err != nil {
		t.Fatal(err)
	}
	// a dispatched line has no process to look at; the sign-in's own tests look at one
	for _, method := range DaemonCloudMethods(&DaemonCloudBackends{
		Wizard:       func(*Sidecar) (*CloudWizard, error) { return wizard, nil },
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	world.wizard = wizard
	world.daemon = daemon
	return world
}

// One call in mode, confirmed as asked: its reply decoded into reply, or the rpc's error.
func (self *testCloudDaemonWorld) call(t *testing.T, mode string, method string, params any, confirmed bool, reply any) *DaemonRpcError {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: method, Params: encoded, UrConfirmed: confirmed})
	if err != nil {
		t.Fatal(err)
	}
	response := dispatchTest(self.daemon, mode, string(line))
	if response.Error != nil {
		return response.Error
	}
	if reply != nil {
		if err := json.Unmarshal(response.Result, reply); err != nil {
			t.Fatal(err)
		}
	}
	return nil
}

// The first path (FS-143's engine part): a confirmed control session's cloud.create plans the stack, mints the invite,
// makes the VM, reads its boot line, verifies its identity through GET /sidecar/identity/<id> and opens the person's
// admission card; once the network admits the VM, cloud.create again designates it, which posts one IndexerSet; and
// cloud.status reads the stack. No call reaches compute (D-BAL-16).
func TestCloudDaemonCreateToAdmissionAndDesignation(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	params := &DaemonCloudCreateParams{CloudCreateParams: *testCloudCreateParams()}
	created := &CloudCreateResult{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, params, true, created); rpcErr != nil {
		t.Fatalf("cloud.create: %+v", rpcErr)
	}
	record := created.Record
	if created.Pending != "admission" || record.Step != CloudStepEvidence || record.ApprovalId == nil ||
		record.SidecarId == nil || *record.SidecarId != world.vmId || world.minter.count() != 1 || world.adapter.count("create") != 1 {
		t.Fatalf("the first call: %+v, %+v", created, record)
	}
	items, err := world.sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(items, func(item *SidecarApprovalItem) bool {
		return item.ApprovalId == *record.ApprovalId && item.Kind == SidecarApprovalAdmission && item.SidecarId != nil && *item.SidecarId == world.vmId
	}) {
		t.Fatalf("no admission card for the VM among %d items", len(items))
	}
	if len(world.posted(t)) != 0 {
		t.Fatal("an act was posted before the person's admission")
	}

	// the person approved the card and the log carries the admission
	world.admit(world.vmId, world.memberId, world.n+1)
	resumed := &CloudCreateResult{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: &record.StackId}}, true, resumed); rpcErr != nil {
		t.Fatalf("the resumed cloud.create: %+v", rpcErr)
	}
	if resumed.Pending != "" || resumed.Record.Step != CloudStepDesignate || world.adapter.count("create") != 1 {
		t.Fatalf("the resumed create: %+v", resumed)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_INDEXER_SET {
		t.Fatalf("posted %d statements", len(posts))
	}
	designation := &protocol.IndexerSet{}
	postedBody(t, posts[0], designation)
	if subject, err := IdFromBytes(designation.GetSidecarId()); err != nil || subject != world.vmId ||
		designation.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || len(designation.GetSealedServices()) == 0 {
		t.Fatalf("the designation names %x", designation.GetSidecarId())
	}

	status := &CloudStackStatus{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudStatus, &DaemonCloudStackParams{StackId: record.StackId}, false, status); rpcErr != nil {
		t.Fatalf("cloud.status: %+v", rpcErr)
	}
	if status.Record.Step != CloudStepDesignate || status.Vm == nil || status.Vm.State != "running" {
		t.Fatalf("the status: %+v", status)
	}
	identityCalls := 0
	for _, path := range world.transport.calledPaths() {
		if strings.Contains(path, "/compute") {
			t.Errorf("the wizard called %s", path)
		}
		if strings.HasPrefix(path, "GET /sidecar/identity/") {
			identityCalls += 1
		}
	}
	if identityCalls < 2 {
		t.Fatalf("%d identity lookups", identityCalls)
	}
}

// D-BAL-16 over every method: a create, start, stop, resize, status and delete call no compute route.
func TestCloudNoComputeCalls(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	created := &CloudCreateResult{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, &DaemonCloudCreateParams{CloudCreateParams: *testCloudCreateParams()}, true, created); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	stack := &DaemonCloudStackParams{StackId: created.Record.StackId}
	for _, call := range []struct {
		method string
		params any
	}{
		{method: DaemonMethodCloudStop, params: stack},
		{method: DaemonMethodCloudResize, params: &DaemonCloudResizeParams{StackId: stack.StackId, Shape: "cpu-4", DataDiskGiB: 20}},
		{method: DaemonMethodCloudStart, params: stack},
		{method: DaemonMethodCloudStatus, params: stack},
		{method: DaemonMethodCloudPlan, params: &DaemonCloudPlanParams{CloudPlanArgs: testCloudCreateParams().Plan}},
		{method: DaemonMethodCloudClouds, params: stack},
	} {
		if rpcErr := world.call(t, DaemonModeControl, call.method, call.params, true, nil); rpcErr != nil {
			t.Fatalf("%s: %+v", call.method, rpcErr)
		}
	}
	// an admitted VM's delete is refused before the cloud is asked: its device's revocation comes first, and a store
	// holder this device cannot read fails closed too
	world.admit(world.vmId, world.memberId, world.n+1)
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudDelete, &DaemonCloudDeleteParams{StackId: stack.StackId}, true, nil); rpcErr == nil ||
		world.adapter.count("delete") != 0 {
		t.Fatalf("an admitted VM's delete: %+v", rpcErr)
	}
	for _, path := range world.transport.calledPaths() {
		if strings.Contains(path, "/compute") {
			t.Errorf("the wizard called %s", path)
		}
	}
}

// The acts are Confirm methods: an unconfirmed control call is refused before the wizard is asked, and the reads,
// sign-ins and acts alike are refused from mcp or hook, confirmed or not.
func TestCloudDaemonMethodsNeedConfirmation(t *testing.T) {
	confirmed := []string{}
	for _, method := range DaemonCloudMethods(nil) {
		if !method.Network || method.Handler == nil {
			t.Errorf("%s: network %t", method.Name, method.Network)
		}
		if method.Confirm {
			confirmed = append(confirmed, method.Name)
		}
	}
	slices.Sort(confirmed)
	want := []string{DaemonMethodCloudCreate, DaemonMethodCloudDelete, DaemonMethodCloudEnclaveOffers, DaemonMethodCloudForget, DaemonMethodCloudRegions,
		DaemonMethodCloudResize, DaemonMethodCloudRestart, DaemonMethodCloudShare, DaemonMethodCloudSignIn, DaemonMethodCloudStart, DaemonMethodCloudStop,
		DaemonMethodCloudUpdate, DaemonMethodStorageEnclaveUnlock}
	slices.Sort(want)
	if !slices.Equal(confirmed, want) {
		t.Fatalf("confirm methods %v, want %v", confirmed, want)
	}
	world := newTestCloudDaemonWorld(t)
	for _, method := range want {
		rpcErr := world.call(t, DaemonModeControl, method, &DaemonCloudStackParams{StackId: NewId()}, false, nil)
		if rpcErr == nil || rpcErr.Code != DaemonRpcConfirmationRequired {
			t.Errorf("%s unconfirmed: %+v", method, rpcErr)
		}
	}
	if world.adapter.count("find")+world.adapter.count("create")+world.minter.count() != 0 {
		t.Fatal("an unconfirmed act reached the wizard")
	}
}

// No cloud method runs outside a control session: mcp and hook are refused, the reads and sign-ins by their mode, the
// acts by their confirmation, so no MCP tool reaches a cloud.
func TestCloudDaemonMethodsRefusedThroughMcp(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	for _, method := range DaemonCloudMethods(nil) {
		for _, mode := range []string{DaemonModeMcp, DaemonModeHook} {
			rpcErr := world.call(t, mode, method.Name, &DaemonCloudStackParams{StackId: NewId()}, true, nil)
			switch {
			case rpcErr == nil:
				t.Errorf("%s ran from %s", method.Name, mode)
			case method.Confirm && rpcErr.Code != DaemonRpcConfirmationRequired:
				t.Errorf("%s from %s: %+v", method.Name, mode, rpcErr)
			case !method.Confirm && !strings.Contains(rpcErr.Message, ErrDaemonCloudControlOnly.Error()):
				t.Errorf("%s from %s: %+v", method.Name, mode, rpcErr)
			}
		}
	}
	if len(world.adapter.calls) != 0 || world.minter.count() != 0 {
		t.Fatalf("a refused call reached the cloud: %v", world.adapter.calls)
	}
	// control's reads run
	clouds := []*CloudOffer{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudClouds, &DaemonCloudStackParams{}, false, &clouds); rpcErr != nil ||
		len(clouds) != 1 || clouds[0].Cloud != CloudGcp {
		t.Fatalf("cloud.clouds: %+v, %+v", clouds, rpcErr)
	}
}
