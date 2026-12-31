//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Standing instructions across vault versions, the control boundary and the
// system messages a new or continued run sends.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Reads through the fake vault and the production instruction decoder.
func readHarnessInstructions(ctx context.Context, store *MemberHarnessConfig, maxByteCount int) (*HarnessInstructions, error) {
	config, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	return harnessInstructionsFromConfig(config, maxByteCount)
}

// Applies the production edit to a fake vault store.
func setHarnessInstructions(ctx context.Context, store *MemberHarnessConfig, maxByteCount int, args *MemberHarnessConfigUpdateArgs, vaultId Id, before, text string) error {
	change, err := harnessInstructionsChange(maxByteCount, vaultId, before, text)
	if err != nil {
		return err
	}
	_, err = store.Update(ctx, args, change)
	return err
}

// The limit is UTF-8 bytes, and a second device reads the exact stored text.
func TestHarnessStandingInstructionsVault(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	limit := harnessInstructionsMaxByteCount(world.settings)
	before, err := readHarnessInstructions(t.Context(), world.store, limit)
	if err != nil || before.Text != "" || before.VaultId != world.vaultId || limit != 8192 {
		t.Fatalf("missing instructions: %+v, %v", before, err)
	}
	text := "\t" + strings.Repeat("é", (limit-2)/2) + "\n"
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "", text); err != nil {
		t.Fatal(err)
	}
	laptop := world.storeOf(t, world.laptop)
	read, err := readHarnessInstructions(t.Context(), laptop, limit)
	if err != nil || read.Text != text {
		t.Fatalf("the second device did not read the exact instructions: %v", err)
	}
	readOnly := world.storeOf(t, world.readOnly)
	if read, err := readHarnessInstructions(t.Context(), readOnly, limit); err != nil || read.Text != text {
		t.Fatalf("a read-only device did not read the exact instructions: %v", err)
	}
	for _, invalid := range []string{text + "!", string([]byte{0xff})} {
		if err := setHarnessInstructions(t.Context(), laptop, limit, testMemberConfigConfirmed, world.vaultId, text, invalid); !errors.Is(err, ErrHarnessInstructionsInvalid) {
			t.Fatalf("invalid text was accepted: %v", err)
		}
	}
	for _, writer := range []struct {
		store *MemberHarnessConfig
		args  *MemberHarnessConfigUpdateArgs
	}{
		{store: laptop, args: nil},
		{store: laptop, args: &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, HarnessAncestor: true}},
		{store: readOnly, args: testMemberConfigConfirmed},
		{store: world.storeOf(t, world.enclave), args: testMemberConfigConfirmed},
	} {
		if err := setHarnessInstructions(t.Context(), writer.store, limit, writer.args, world.vaultId, text, "other"); !errors.Is(err, ErrHarnessConfigRefused) {
			t.Fatalf("unauthorized writer: %v", err)
		}
	}
	world.vault.put(world.enclave, []byte(`{"version":1,"instructions":"untrusted writer"}`))
	read, err = readHarnessInstructions(t.Context(), laptop, limit)
	if err != nil || read.Text != text || world.vault.writeCount != 1 {
		t.Fatalf("an unauthorized version replaced the person's text: %v, %d writes", err, world.vault.writeCount)
	}
	// the limit is the settings field's, and an unset one takes the default
	for _, configured := range []int{7, limit + 1} {
		if got := harnessInstructionsMaxByteCount(&ModelsKeySettings{InstructionsMaxByteCount: configured}); got != configured {
			t.Fatalf("configuration %d produced cap %d", configured, got)
		}
	}
	for _, configured := range []int{-1, 0} {
		if got := harnessInstructionsMaxByteCount(&ModelsKeySettings{InstructionsMaxByteCount: configured}); got != limit {
			t.Fatalf("configuration %d produced cap %d", configured, got)
		}
	}
	if got := harnessInstructionsMaxByteCount(nil); got != limit {
		t.Fatalf("no settings produced cap %d", got)
	}
	// a device with a smaller limit refuses the stored text rather than read part of it
	if read, err := readHarnessInstructions(t.Context(), laptop, 7); !errors.Is(err, ErrHarnessInstructionsInvalid) || read != nil {
		t.Fatalf("a text past the reader's limit was read: %+v, %v", read, err)
	}
}

// A real confirmed write and the following read use the admitted replica,
// vault, committed identity and verified authorization pin.
func TestHarnessStandingInstructionsSignedVault(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"future": [1.00],"instructions":"old"}`)
	reading, err := world.core.HarnessInstructions(t.Context())
	if err != nil || reading.VaultId != world.vault.repoId || reading.Text != "old" {
		t.Fatalf("the admitted read: %+v, %v", reading, err)
	}
	const updated = "New instructions.\r\n"
	if err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, reading.VaultId, reading.Text, updated); err != nil {
		t.Fatal(err)
	}
	if len(server.postedStatements) != 1 {
		t.Fatalf("posted %d pushes", len(server.postedStatements))
	}
	statement, err := ParseEvsStatement(server.postedStatements[0])
	if err != nil {
		t.Fatal(err)
	}
	push := statement.Push
	identity := world.core.Identity()
	if err := statement.Verify(identity.IdentityPublicKey); err != nil ||
		!proto.Equal(push.GetAuth(), world.config.log.Pin()) ||
		!bytes.Equal(push.GetSignerSidecarId(), identity.SidecarId.Bytes()) ||
		!bytes.Equal(push.GetClientId(), identity.ClientId.Bytes()) ||
		!bytes.Equal(push.GetRepoId(), world.vault.repoId.Bytes()) {
		t.Fatalf("the signed push does not match the authorized identity and vault: %v", err)
	}
	current, err := world.core.HarnessInstructions(t.Context())
	if err != nil || current.Text != updated {
		t.Fatalf("updated native instructions: %+v, %v", current, err)
	}
}

// Persists a separate reader identity and binds a native replica to the actual
// signed configuration. An admin from another member admits the device, so it
// is read-only and has no consent from the vault owner.
func newTestHarnessInstructionsReadOnly(t *testing.T) (*testSafetyApprovalWorld, *Sidecar, testConfigDevice) {
	t.Helper()
	world, core, device := newTestHarnessInstructionsUnconsented(t, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	if !configRowReadOnly(world.config.log.State().SidecarRow(device.sidecarId)) {
		t.Fatal("the fixture was not a read-only device")
	}
	return world, core, device
}

// The same device with other capabilities: admitted by somebody else and never consented by its member, so it approves
// nothing.
func newTestHarnessInstructionsUnconsented(t *testing.T, capabilities uint32) (*testSafetyApprovalWorld, *Sidecar, testConfigDevice) {
	t.Helper()
	const content = `{"version":1,"instructions":"Owner's standing instructions."}`
	world := newTestSafetyApprovalWorld(t, content)
	// A segment gives the shared read an object to receipt before decryption.
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(content), segment: true})
	net := world.config
	adminMemberId, admin := net.consentedMember("instructions admin member")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminMemberId.Bytes()},
	})
	device := net.device("instructions read-only device", net.ownerMemberId)
	net.admitDevice(admin, device, capabilities)
	authority, err := NewMemberHarnessConfigAuthority(net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	if authority.ConfigWriter(device.sidecarId, device.memberId) || authority.ApprovalCapable(device.sidecarId) {
		t.Fatal("the fixture was not an unconsented device of the vault owner")
	}

	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	keys := &sidecarIdentityKeys{
		identitySeed:  device.key.Seed(),
		clientKeySeed: testConfigDeviceKey("instructions read-only client").Seed(),
	}
	defer keys.erase()
	clientId := testConfigId("instructions read-only client")
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: net.networkId, SidecarId: device.sidecarId, ClientId: clientId, Generation: 1, IssuedAt: testAttestNow,
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	secrets := instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	identity, err := persistSidecarIdentity(secrets, keys, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: net.networkId, SidecarId: device.sidecarId, ClientId: clientId,
		Generation: 1, ConnectInstanceId: testConfigId("instructions read-only instance"),
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	settings := cheapKeychainSettings()
	settings.Clock = world.attest.clock
	core := &Sidecar{
		ctx: ctx, cancel: cancel, instance: instance, networkId: &net.networkId, identity: identity,
		coreSecrets: secrets, settings: settings, clock: settings.Clock, log: NewNoopLogger(),
	}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	core.authorities.authority = client.Authority()
	evs := world.vault.reader(t, device.sidecarId).client
	replica := &MemberReplica{
		running: core, ctx: ctx, identity: *identity.clone(), evs: evs,
		follower: &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: client},
	}
	evs.args.NetworkId = net.networkId
	evs.args.Identity = replica.activeIdentity
	evs.args.Sign = core.Sign
	evs.args.Config = replica.verifiedConfig
	core.memberReplica = replica
	core.configFollower.Store(replica.follower)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, newSidecarModels, nil),
	}))
	bindTestHarnessInstructionsReceipts(t, world.vault, core, replica, client, device)
	return world, core, device
}

// Uses the member replica's production record binding and serves the
// receipt's segment upload and signed deposit inside the fixture.
func bindTestHarnessInstructionsReceipts(t *testing.T, vault *evsTestWorld, core *Sidecar, replica *MemberReplica,
	config *ConfigClient, device testConfigDevice) {
	t.Helper()
	evs := replica.evs
	record, err := core.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.bindMemberReplica(config, evs, func() bool {
		return core.MemberReplica() == replica && replica.Config() == config
	}); err != nil {
		t.Fatal(err)
	}
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	repoId := vault.repoId
	evs.args.Gkm = &mailSendCheckpointGkm{GkmClient: evs.args.Gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("instructions receipt group"), Generation: 1,
		Commitment: evsTestBytes("instructions receipt commitment", 32),
		PublicKey:  key.PublicKey().Bytes(), NotAfter: evs.clock.Now().Add(time.Hour),
	}}
	uploads := newEvsTestPushServer(t, &evsTestWorld{
		repoId: repoId, signer: &evsTestSigner{sidecarId: device.sidecarId, privateKey: device.key}, segments: map[string][]byte{},
	})
	refId := EvsDepositRefId(repoId, device.sidecarId)
	base := EvsChainStart(repoId, refId)
	pushPath := "/evs/v1/repos/" + evsUrlId(repoId) + "/push"
	handler := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut {
			uploads.serveSegment(response, request)
			return
		}
		if request.Method != http.MethodPost || request.URL.Path != pushPath {
			vault.ServeHTTP(response, request)
			return
		}
		body, err := io.ReadAll(request.Body)
		deposit := &protocol.EvsPushRequest{}
		if err != nil || proto.Unmarshal(body, deposit) != nil {
			t.Error("the fixture received an unreadable receipt deposit request")
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		statement, err := ParseEvsStatement(deposit.GetStatement())
		if err != nil {
			t.Errorf("the receipt deposit statement did not parse: %v", err)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		state := config.State()
		auth := newConfigRecordAuth(state, core.clock.Now())
		push := statement.Push
		receipts := deposit.GetReceipts()
		if !auth.ReceiptOnly(repoId, device.sidecarId) || !proto.Equal(push.GetAuth(), auth.Pin()) ||
			statement.Verify(auth.IdentityKey(device.sidecarId)) != nil || !bytes.Equal(push.GetRepoId(), repoId.Bytes()) ||
			!bytes.Equal(push.GetRefId(), refId.Bytes()) || !bytes.Equal(push.GetOwnerSidecarId(), device.sidecarId.Bytes()) ||
			!bytes.Equal(push.GetSignerSidecarId(), device.sidecarId.Bytes()) || !bytes.Equal(push.GetClientId(), core.Identity().ClientId.Bytes()) ||
			push.GetRefKind() != uint32(protocol.EvsRefKind_EVS_REF_DEPOSIT) || push.GetBaseVersion() != 0 ||
			!bytes.Equal(push.GetBaseChain(), base[:]) || len(receipts) != 1 ||
			!bytes.Equal(receipts[0].GetUploaderSidecarId(), device.sidecarId.Bytes()) {
			t.Error("the receipt deposit lacked the reader's signature, standing authority or uploaded segment")
			response.WriteHeader(http.StatusForbidden)
			return
		}
		if _, err := EvsCheckPayload(statement, deposit.GetPayload()); err != nil {
			t.Errorf("the signed receipt deposit payload did not verify: %v", err)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		next := EvsChainNext(base, Id(push.GetPushId()), statement.Sha256)
		reply, err := proto.Marshal(&protocol.EvsPushReply{
			Version: 1, DepositHead: &protocol.EvsDepositHead{Version: 1, Chain: next[:]},
		})
		if err != nil {
			t.Errorf("the receipt acknowledgement did not encode: %v", err)
			response.WriteHeader(http.StatusInternalServerError)
			return
		}
		response.Write(reply)
	})
	evs.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: handler})
}

// The owner's explicit vault share supplies read access without granting the
// separately admitted device any authority to edit standing instructions.
func TestHarnessStandingInstructionsNativeSharedReader(t *testing.T) {
	world, core, device := newTestHarnessInstructionsReadOnly(t)
	if read, err := core.HarnessInstructions(t.Context()); read != nil || !errors.Is(err, ErrHarnessConfigUnavailable) || world.vault.reads != 0 {
		t.Fatalf("unshared reader reached the vault: %+v, %v, %d reads", read, err, world.vault.reads)
	}
	net := world.config
	net.mustPost(net.owner, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{
		Header: net.header(), RepoId: world.vault.repoId.Bytes(), Subject: device.sidecarId.Bytes(),
	})
	read, err := core.HarnessInstructions(t.Context())
	if err != nil || read.Text != "Owner's standing instructions." || read.VaultId != world.vault.repoId || world.vault.reads == 0 {
		t.Fatalf("shared reader did not open the member's own vault: %+v, %v", read, err)
	}
	record, err := core.Record()
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := record.Receipts().readDocuments(read.VaultId)
	if err != nil || len(receipts) != 1 {
		t.Fatalf("the shared read kept %d receipts: %v", len(receipts), err)
	}
	path := world.vault.paths[MemberHarnessConfigPath]
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(path.versions[path.newest].entryBytes, entry); err != nil || len(entry.GetChain()) != 1 {
		t.Fatalf("the fixture did not have one instruction segment: %v", err)
	}
	receipt := receipts[0]
	if receipt.CommittedDay == "" || receipt.Purpose != uint32(RecordReadPurposeRead) || len(receipt.ObjectIds) != 1 ||
		!bytes.Equal(receipt.ObjectIds[0], entry.GetChain()[0].GetId()) {
		t.Fatalf("the shared read did not commit a receipt for its instruction segment: %+v", receipt)
	}
	if err := core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, read.VaultId, read.Text, "replacement"); err == nil {
		t.Fatal("the read-only share allowed an edit")
	}
}

// A share revoked or expired while the signed config file is being read must
// withhold the text. Expiry changes the live ACL without advancing the pin.
func TestHarnessStandingInstructionsNativeShareEndsDuringRead(t *testing.T) {
	for _, revoked := range []bool{true, false} {
		world, core, device := newTestHarnessInstructionsReadOnly(t)
		net := world.config
		expires := time.UnixMilli(net.timeMs).Add(time.Hour)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{
			Header: net.header(), RepoId: world.vault.repoId.Bytes(), Subject: device.sidecarId.Bytes(), Expires: expires.UnixMilli(),
		})
		state := net.log.State()
		var changed atomic.Bool
		world.vault.beforeRead = func(*protocol.EvsReadRequest) {
			if !changed.CompareAndSwap(false, true) {
				return
			}
			if revoked {
				net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{
					Header: net.header(), RepoId: world.vault.repoId.Bytes(), Subject: device.sidecarId.Bytes(),
				})
			} else {
				world.attest.clock.Set(expires)
			}
		}
		read, err := core.HarnessInstructions(t.Context())
		if read != nil || !errors.Is(err, ErrHarnessConfigUnavailable) || !changed.Load() || (net.log.State() != state) != revoked {
			t.Fatalf("share ending in flight (revoked=%v): %+v, %v, entered read %v", revoked, read, err, changed.Load())
		}
		reads := world.vault.reads
		if read, err := core.HarnessInstructions(t.Context()); read != nil || !errors.Is(err, ErrHarnessConfigUnavailable) || world.vault.reads != reads {
			t.Fatalf("a later read crossed a share that had ended: %+v, %v", read, err)
		}
	}
}

// Instruction text obtained during an authority transition is withheld.
func TestHarnessStandingInstructionsReadAuthorityChanges(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1,"instructions":"old owner text"}`)
	var changed atomic.Bool
	world.vault.beforeRead = func(*protocol.EvsReadRequest) {
		if changed.CompareAndSwap(false, true) {
			world.core.InstallAuthority(nil)
		}
	}
	read, err := world.core.HarnessInstructions(t.Context())
	if read != nil || !errors.Is(err, ErrHarnessConfigUnavailable) || !changed.Load() {
		t.Fatalf("the lost authority still published %+v, %v (changed %v)", read, err, changed.Load())
	}
}

// A statement any of the network's devices posts moves its config on, which can
// land inside a read. The read starts over under the new config, so the person's
// new run opens; a config that moves under every try ends the read.
func TestHarnessStandingInstructionsReadConfigMovesOn(t *testing.T) {
	for _, always := range []bool{false, true} {
		world := newTestSafetyApprovalWorld(t, `{"version":1,"instructions":"Dana's standing text"}`)
		admitted := 0
		world.vault.beforeRead = func(*protocol.EvsReadRequest) {
			if admitted == 0 || always {
				admitted += 1
				world.config.admitMemberDevice(fmt.Sprintf("device %d admitted during the read", admitted))
			}
		}
		read, err := world.core.HarnessInstructions(t.Context())
		if always {
			if read != nil || !errors.Is(err, ErrHarnessConfigUnavailable) || admitted < world.core.settings.ModelsKey.ConfigReadAttemptCount {
				t.Fatalf("a config that never rests: %+v, %v after %d statements", read, err, admitted)
			}
			continue
		}
		if err != nil || read.Text != "Dana's standing text" || admitted != 1 {
			t.Fatalf("one statement during the read: %+v, %v after %d statements", read, err, admitted)
		}
	}
}

// Within one attempt a path conflict retries only while the authorization pin that admitted the edit still owns it. Once
// the pin is gone the edit starts over whole: judged again, and signed under the pin that stands, over the version that won.
func TestHarnessStandingInstructionsCasAuthorityChanges(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1,"instructions":"old"}`)
	oldVersion, _ := world.vault.head()
	oldPin := world.core.MemberReplica().Config().State().Pin()
	server.onPush = func(statement *EvsStatement) {
		if len(server.postedStatements) == 1 {
			world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"instructions":"old","other":true}`)})
			world.config.admitMemberDevice("new member during instruction edit")
			return
		}
		if auth := statement.Push.GetAuth(); proto.Equal(auth, oldPin) || !proto.Equal(auth, world.core.MemberReplica().Config().State().Pin()) {
			t.Errorf("the edit started over under the pin %v, after %v", auth, oldPin)
		}
	}
	if err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "old", "new"); err != nil {
		t.Fatalf("the edit after losing its authorization pin: %v", err)
	}
	if version, _ := world.vault.head(); version != oldVersion+2 || len(server.postedStatements) != 2 {
		t.Fatalf("version %d after %d, %d pushes", version, oldVersion, len(server.postedStatements))
	}
	if text, _ := testHarnessConfigText(t, world); !strings.Contains(text, `"other":true`) || !strings.Contains(text, `"instructions":"new"`) {
		t.Fatalf("the edit that started over left %s", text)
	}
}

// Losing the local identity lifetime after signing stops the first submission
// and stops resubmission after a service-token renewal.
func TestHarnessStandingInstructionsPushLifetimeChanges(t *testing.T) {
	for _, renew := range []bool{false, true} {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		client := world.core.MemberReplica().evs
		if renew {
			server.pushRefusals = []*evsTestRefusal{{
				status: http.StatusUnauthorized,
				reply:  &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED},
			}}
		}
		var signed atomic.Bool
		sign := client.args.Sign
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			answer, err := sign(purpose, kind, body, agentId)
			signed.Store(err == nil)
			return answer, err
		}
		token := client.http.serviceToken
		client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
			if signed.Load() && (!renew || len(server.postedStatements) == 1) {
				world.core.instance.Lock()
				if err := world.core.instance.Unlock(testPass); err != nil {
					t.Fatal(err)
				}
			}
			return token(ctx, resource, scopes)
		}
		base, _ := world.vault.head()
		err := world.core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, world.vault.repoId, "", "one change")
		if !errors.Is(err, ErrHarnessConfigUnavailable) || !signed.Load() {
			t.Fatalf("lost scope when renewing=%v: %v", renew, err)
		}
		if head, _ := world.vault.head(); head != base {
			t.Fatal("a write crossed the end of its lifetime")
		}
		if count := len(server.postedStatements); (!renew && count != 0) || (renew && count != 1) {
			t.Fatalf("unexpected submissions when renewing=%v: %d", renew, count)
		}
	}
}

// A concurrent unrelated write can win and survive the retry. A concurrent
// edit of the instructions or a different vault refuses the stale save.
func TestHarnessStandingInstructionsCompareAndSet(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	limit := harnessInstructionsMaxByteCount(world.settings)
	world.vault.put(world.laptop, []byte(`{"version":1,"instructions":"old"}`))
	world.vault.beforeWrite = func() {
		world.vault.put(world.laptop, []byte(`{"version":1,"future":  [1.00, "\ud800"],"instructions":"old"}`))
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "old", "new"); err != nil {
		t.Fatal(err)
	}
	newest := func() string { return string(world.vault.versions[len(world.vault.versions)-1].data) }
	if want := `{"version":1,"future":  [1.00, "\ud800"],"instructions":"new"}`; newest() != want {
		t.Fatalf("the unrelated key changed: %s", newest())
	}
	world.vault.beforeWrite = func() {
		world.vault.put(world.laptop, []byte(`{"version":1,"instructions":"other device"}`))
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "new", "stale edit"); !errors.Is(err, ErrHarnessInstructionsChanged) {
		t.Fatalf("a stale editor did not get a conflict: %v", err)
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, NewId(), "other device", "wrong vault"); !errors.Is(err, ErrHarnessInstructionsChanged) {
		t.Fatalf("the editor could write to a different vault: %v", err)
	}
	if newest() != `{"version":1,"instructions":"other device"}` || world.vault.writeCount != 1 {
		t.Fatalf("a conflicting edit changed the vault: %s", newest())
	}
	if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "other device", ""); err != nil {
		t.Fatal(err)
	}
	if newest() != `{"version":1}` {
		t.Fatalf("clearing instructions left %s", newest())
	}
}

// JSON escapes must decode to Unicode scalars, including when the config
// came from an older device. An unreadable file or key supplies no text.
func TestHarnessStandingInstructionsUnreadable(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	limit := harnessInstructionsMaxByteCount(world.settings)
	for _, key := range []string{`null`, `3`, `"\ud800"`, `"\udc00"`} {
		world.vault.put(world.laptop, []byte(`{"version":1,"instructions":`+key+`}`))
		if read, err := readHarnessInstructions(t.Context(), world.store, limit); read != nil || !errors.Is(err, ErrHarnessInstructionsInvalid) {
			t.Fatalf("invalid instructions %s read as %+v, %v", key, read, err)
		}
		if err := setHarnessInstructions(t.Context(), world.store, limit, testMemberConfigConfirmed, world.vaultId, "", "replacement"); !errors.Is(err, ErrHarnessInstructionsInvalid) {
			t.Fatalf("an edit overwrote malformed instructions: %v", err)
		}
	}
	world.vault.put(world.laptop, []byte(`{"version":1,"instructions":"\ud83d\ude00\ufffd"}`))
	read, err := readHarnessInstructions(t.Context(), world.store, limit)
	if err != nil || read.Text != "😀�" {
		t.Fatalf("valid scalar escapes read as %+v, %v", read, err)
	}
	world.vault.put(world.laptop, []byte(`{"version":2,"instructions":"unknown schema"}`))
	if read, err := readHarnessInstructions(t.Context(), world.store, limit); read != nil || !errors.Is(err, ErrHarnessConfigUnreadable) {
		t.Fatalf("an unreadable config supplied instructions: %+v, %v", read, err)
	}
}

// A native test Harness reads the same versioned member config as the Sidecar.
type testHarnessInstructionsNetwork struct {
	harnessDesignNetwork
	store *MemberHarnessConfig
}

// The instructions as the fixture's vault reads now.
func (self *testHarnessInstructionsNetwork) HarnessInstructions(ctx context.Context) (*HarnessInstructions, error) {
	return readHarnessInstructions(ctx, self.store, harnessInstructionsMaxByteCount(nil))
}

// Edits affect new runs. The existing run keeps its journaled text, and a
// continuation after clearing overrides the inherited section with an empty one.
func TestHarnessStandingInstructionsRunSnapshot(t *testing.T) {
	config := newTestMemberConfigWorld(t)
	config.vault.put(config.laptop, []byte(`{"version":1,"instructions":"First instruction."}`))
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Network: &testHarnessInstructionsNetwork{store: config.store}})
	first := world.agent(t, &HarnessAgentSpec{Instructions: "Agent spec instruction."}).(*harnessAgent)
	config.vault.put(config.laptop, []byte(`{"version":1,"instructions":"Second instruction."}`))
	second := world.agent(t, &HarnessAgentSpec{Instructions: "Agent spec instruction."}).(*harnessAgent)
	world.router.script(harnessTextCall("first reply"), harnessTextCall("second reply"))
	for _, agent := range []*harnessAgent{first, second} {
		harnessPromptIdle(t, agent, "my request")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for i, text := range []string{"First instruction.", "Second instruction."} {
		request := world.router.made()[i]
		_, got := InferCacheSaltCut(request.Messages[0].Text())
		want := strings.Join([]string{world.skill.text, []*harnessAgent{first, second}[i].toolSet.ownText(harnessStrongLimits), text}, "\n\n")
		// the spec's instructions open the first message (entry 25 §50.4), then the prompt's situation note, then its
		// words (harness_situation_prompt.go)
		if got != want || len(request.Messages) != 4 || request.Messages[1].Text() != "Agent spec instruction." ||
			!strings.HasPrefix(request.Messages[2].Text(), "Situation\n") || request.Messages[3].Text() != "my request" {
			t.Fatalf("run %d's prompt: %q", i+1, got)
		}
	}
	config.vault.put(config.laptop, []byte(`{"version":1}`))
	continued, err := world.harness.Continue(t.Context(), &HarnessAgentSpec{Model: harnessTestModel}, &HarnessContinuation{
		ParentRunId: first.Run().Id(), ParentNodeId: first.leafNodeId,
	})
	if err != nil {
		t.Fatal(err)
	}
	items := []*SessionRenderItem{}
	for _, agent := range []*harnessAgent{first, continued.(*harnessAgent)} {
		node := world.journal.node(agent.Run().Id(), agent.systemNodeId)
		item, err := node.Entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, &SessionRenderItem{Item: item})
	}
	system, _, _, err := sessionHarnessSystem(items)
	if err != nil || strings.Contains(system, "First instruction.") {
		t.Fatalf("the production renderer kept a cleared instruction: %q, %v", system, err)
	}
}

// An unavailable member vault does not silently start a new native run.
func TestHarnessStandingInstructionsRunReadFailure(t *testing.T) {
	config := newTestMemberConfigWorld(t)
	config.vault.historyErr = errors.New("vault unavailable")
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Network: &testHarnessInstructionsNetwork{store: config.store}})
	if agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel}); agent != nil ||
		!errors.Is(err, config.vault.historyErr) || len(world.skill.registrations) != 0 {
		t.Fatalf("agent=%v, registrations=%d, err=%v", agent, len(world.skill.registrations), err)
	}
}

// A hook, an unknown or harness-bound caller, and an unconfirmed write fail
// before reading or writing the selected Sidecar.
func TestHarnessStandingInstructionsDaemonBoundary(t *testing.T) {
	for _, row := range []struct {
		name      string
		mode      string
		pid       int64
		confirmed bool
		under     bool
		writeOnly bool
	}{
		{name: "hook", mode: DaemonModeHook, pid: 42, confirmed: true},
		{name: "mcp", mode: DaemonModeMcp, pid: 42, confirmed: true},
		{name: "unknown caller", mode: DaemonModeControl, confirmed: true},
		{name: "under harness", mode: DaemonModeControl, pid: 42, confirmed: true, under: true},
		{name: "no confirmation", mode: DaemonModeControl, pid: 42, writeOnly: true},
	} {
		methods := HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return row.under })
		for _, method := range methods {
			if row.writeOnly && !method.Confirm {
				continue
			}
			call := &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: row.mode, PeerPid: row.pid}, Confirmed: row.confirmed}
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrHarnessPersonOnly) {
				t.Fatalf("%s, %s: %v", row.name, method.Name, err)
			}
		}
	}
	methods := HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return false })
	for _, method := range methods {
		if method.Name == HarnessDaemonMethodInstructionsSet {
			if !method.Confirm || !method.Network {
				t.Fatal("the write is not a network-bound Confirm method")
			}
			call := &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 42}, Confirmed: true,
				Params: json.RawMessage(`{"text":"\ud800","before":"","vault":"` + NewId().String() + `"}`)}
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, errHarnessInstructionsDaemonParams) {
				t.Fatalf("a surrogate escaped the wire parser: %v", err)
			}
			return
		}
	}
	t.Fatal("missing instructions write method")
}

// The first chat on a device its network let in a moment ago, before another device has delivered the first key of the
// person's vault (HOME-4 on ur.io): the run waits for that key and starts with their instructions. Past the bound it is
// told what is waited for, which a page answers unavailable, to be asked again, and not failed.
func TestHarnessStandingInstructionsWaitForTheVaultFirstKey(t *testing.T) {
	registerTestConfigAclCompiler(t)
	const original = "Standing instructions of a vault given a moment ago."
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1,"instructions":"`+original+`"}`)
	evs, keys := world.core.EvsClient(), newEvsTestFirstKeyGkm()
	evs.args.Gkm = keys
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: world.core}}

	evs.settings = DefaultEvsSettings()
	evs.settings.FirstKeyTimeout = time.Millisecond
	_, err := harness.standingInstructions(t.Context())
	if !errors.Is(err, ErrEvsFirstKeyWaits) || !errors.Is(err, ErrGkmUnavailable) || harnessPageCode(err) != harnessPageCodeUnavailable {
		t.Errorf("a run's start with no key past its bound: %v", err)
	}

	evs.settings = DefaultEvsSettings()
	// the world's own clock fires every wait at once, and the bound would race the key
	evs.clock = evsTestStillClock{}
	for len(keys.asked) != 0 {
		<-keys.asked
	}
	type started struct {
		text string
		err  error
	}
	ended := make(chan started, 1)
	go func() {
		text, err := harness.standingInstructions(t.Context())
		ended <- started{text: text, err: err}
	}()
	select {
	case <-keys.asked:
	case run := <-ended:
		t.Fatalf("the run's start ended before the key came: %q, %v", run.text, run.err)
	}
	keys.take()
	if run := <-ended; run.err != nil || run.text != original {
		t.Errorf("the run's start once the key came: %q, %v", run.text, run.err)
	}
}

// The desktop daemon opens no member replica. A member daemon reads and edits the person's standing instructions
// through its standing follower and attached EVS component, as approvals.settings and approvals.mode do, so every
// run on it starts with them (§33.7, D-INTENT-3) and the daemon's show and confirmed set methods reach the vault.
// A lost authority reads nothing.
func TestHarnessStandingInstructionsDaemonFollower(t *testing.T) {
	registerTestConfigAclCompiler(t)
	const original = "Daemon's standing instructions."
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1,"instructions":"`+original+`"}`)
	if world.core.MemberReplica() != nil {
		t.Fatal("the daemon's composition opened a member replica")
	}
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: world.core}}
	if text, err := harness.standingInstructions(t.Context()); err != nil || text != original || world.vault.reads == 0 {
		t.Fatalf("a daemon run's snapshot: %q, %v, %d reads", text, err, world.vault.reads)
	}

	var show, set *DaemonMethod
	for _, method := range HarnessInstructionsDaemonMethods(func(context.Context, *DaemonCall) bool { return false }) {
		switch method.Name {
		case HarnessDaemonMethodInstructionsShow:
			show = method
		case HarnessDaemonMethodInstructionsSet:
			set = method
		}
	}
	if show == nil || set == nil {
		t.Fatal("missing an instructions method")
	}
	hello := &DaemonHello{Mode: DaemonModeControl, PeerPid: 42}
	answer, err := show.Handler(t.Context(), &DaemonCall{Sidecar: world.core, Hello: hello})
	read, _ := answer.(*HarnessInstructions)
	if err != nil || read == nil || read.Text != original || read.VaultId != world.vault.repoId {
		t.Fatalf("the daemon's show: %+v, %v", answer, err)
	}

	server := newEvsTestPushServer(t, world.vault)
	server.know(MemberHarnessConfigPath)
	evs := world.core.EvsClient()
	evs.args.Gkm = newEvsTestWriteGkm()
	evs.args.Sign = world.core.Sign
	evs.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: server})
	const updated = "Edited on the desktop.\n"
	before, err := json.Marshal(read.Text)
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(updated)
	if err != nil {
		t.Fatal(err)
	}
	params := `{"vault":"` + read.VaultId.String() + `","before":` + string(before) + `,"text":` + string(text) + `}`
	if _, err := set.Handler(t.Context(), &DaemonCall{Sidecar: world.core, Hello: hello, Confirmed: true, Params: json.RawMessage(params)}); err != nil {
		t.Fatalf("the daemon's confirmed set: %v", err)
	}
	if len(server.postedStatements) != 1 {
		t.Fatalf("the confirmed set pushed %d statements", len(server.postedStatements))
	}
	statement, err := ParseEvsStatement(server.postedStatements[0])
	if err != nil {
		t.Fatal(err)
	}
	identity := world.core.Identity()
	if err := statement.Verify(identity.IdentityPublicKey); err != nil || !proto.Equal(statement.Push.GetAuth(), world.config.log.Pin()) ||
		!bytes.Equal(statement.Push.GetSignerSidecarId(), identity.SidecarId.Bytes()) ||
		!bytes.Equal(statement.Push.GetClientId(), identity.ClientId.Bytes()) ||
		!bytes.Equal(statement.Push.GetRepoId(), world.vault.repoId.Bytes()) {
		t.Fatalf("the push did not bind the daemon's device, pin and the member's vault: %v", err)
	}
	if text, err := harness.standingInstructions(t.Context()); err != nil || text != updated {
		t.Fatalf("the next daemon run's snapshot: %q, %v", text, err)
	}

	world.core.InstallAuthority(nil)
	reads := world.vault.reads
	if text, err := harness.standingInstructions(t.Context()); text != "" || !errors.Is(err, ErrHarnessConfigUnavailable) || world.vault.reads != reads {
		t.Fatalf("a daemon without its authority read %q, %v, %d reads after %d", text, err, world.vault.reads, reads)
	}
}

// The person's standing instructions are theirs, not the skill (§7.4, §33.7): the rendered tool budget recheck counts
// the skill sections alone, and a weak tools_load replay expects the person's section the run started with, no other.
func TestHarnessStandingInstructionsOutsideToolBudget(t *testing.T) {
	saltLine, err := NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	set := &harnessToolSet{coreSkill: (&harnessToolSet{}).ownText("core skill\n\n" + harnessStrongLimits), skills: []*HarnessToolSkill{{Name: SupportSkillName, Text: "support skill"}}}
	sections := harnessStrengthSections(HarnessStrengthStrong, saltLine, "core skill", set, "Person's rule.", false)
	now := time.UnixMilli(1_765_000_000_000)
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", now, NewHarnessPiSystemMessage(sections, nil, now.UnixMilli()))
	item, err := entry.Json()
	if err != nil {
		t.Fatal(err)
	}
	system, _, byteCounts, err := sessionHarnessSystem([]*SessionRenderItem{{Item: item}})
	if err != nil {
		t.Fatal(err)
	}
	// the spec's instructions open the first message, never the head (entry 25 §50.4, D-CACHE-5)
	if _, text := InferCacheSaltCut(system); !strings.HasPrefix(text, "core skill\n\n") ||
		!strings.Contains(text, "\n\nPerson's rule.") || strings.Contains(text, "Spec instruction.") {
		t.Fatalf("system: %q", system)
	}
	if len(byteCounts) != 2 || byteCounts[0] != len(set.coreSkill) || byteCounts[1] != len("support skill") {
		t.Fatalf("skill section byte counts: %v", byteCounts)
	}

	nodes := []*SessionRenderNode{{Item: item}}
	started := &harnessToolLoadProjection{saltLine: saltLine, personInstructions: "Person's rule."}
	if !started.matchesSections(nodes, set) {
		t.Fatal("the replay refused the person's section the run started with")
	}
	unaware := &harnessToolLoadProjection{saltLine: saltLine}
	if unaware.matchesSections(nodes, set) {
		t.Fatal("the replay took a person's section it did not expect")
	}
	// a system with no instructions section is no system a projection expecting one takes
	if expecting := (&harnessToolLoadProjection{saltLine: saltLine, instructions: "Spec instruction.", personInstructions: "Person's rule."}); expecting.matchesSections(nodes, set) {
		t.Fatal("the replay took a system without the instructions it expected")
	}
	changed := &harnessToolLoadProjection{saltLine: saltLine, personInstructions: "Another rule."}
	if changed.matchesSections(nodes, set) {
		t.Fatal("the replay took another text for the person's section")
	}

	// a continuation writes the section even when it is empty, so the continued run's text is cleared, and the empty
	// section counts nothing against the budget
	cleared := harnessStrengthSections(HarnessStrengthStrong, saltLine, "core skill", set, "", true)
	held := false
	for _, section := range cleared {
		if section.Name == harnessPersonInstructionsSection {
			held = section.Text == ""
		}
	}
	if !held {
		t.Fatalf("a continuation's sections: %v", cleared)
	}
	if fresh := harnessStrengthSections(HarnessStrengthStrong, saltLine, "core skill", set, "", false); len(fresh) != 2 {
		t.Fatalf("a new run without standing instructions wrote %d sections", len(fresh))
	}
}

// A date follows only the standing text. Another save of the same text
// cannot turn an old instruction into a fresh edit on a different device.
func TestHarnessStandingInstructionsDate(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	stamp := time.Date(2026, 7, 20, 18, 15, 0, 0, time.UTC)
	limit := harnessInstructionsMaxByteCount(world.settings)
	for i, before := range []string{"", "Summarize first."} {
		change, err := harnessInstructionsChange(limit, world.vaultId, before, "Summarize first.")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, harnessInstructionsAt(change, stamp.Add(time.Duration(i)*time.Hour))); err != nil {
			t.Fatal(err)
		}
		view, err := readHarnessInstructions(t.Context(), world.storeOf(t, world.laptop), limit)
		if err != nil || view.Text != "Summarize first." || !view.ChangedAt.Equal(stamp) {
			t.Fatalf("dated view %+v: %v", view, err)
		}
	}
}

// A transport whose every dial is refused, as with no way out to the network, and counted.
type testInstructionsUnplugged struct {
	asks atomic.Int64
}

func (self *testInstructionsUnplugged) RoundTrip(request *http.Request) (*http.Response, error) {
	self.asks.Add(1)
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
}

// A run opens while the member's store is away: it takes the instructions, the cache mode, the models key of a model on this device and
// who reviews its work as the store gave them last, and goes on without a memory this device has never read (D-PAR-10). A model
// elsewhere starts only on what the person allows now, and a store whose front refuses has answered (owner decision 1142). Each is
// the Sidecar's own read.
func TestHarnessRunOpensWhileTheMembersStoreIsAway(t *testing.T) {
	ctx := t.Context()
	world := newTestSafetyApprovalWorld(t, `{"version":1,"instructions":"Dana's standing text","harness":{"cache_longer":"auto"},"models":{"default":"kept-model"},`+
		`"agent_reviewers":{"lead":{"reviewer":{"model":"auto","on":true}}}}`)
	core := world.core
	checkRun := func(when string) {
		t.Helper()
		if read, err := core.HarnessInstructions(ctx); err != nil || read.Text != "Dana's standing text" {
			t.Errorf("%s, the instructions read %+v: %v", when, read, err)
		}
		if mode := core.HarnessCacheLonger(ctx); mode != HarnessCacheLongerAuto {
			t.Errorf("%s, the cache mode reads %q", when, mode)
		}
	}
	check := func(when string) {
		t.Helper()
		checkRun(when)
		if read, err := core.ModelsKeyOnDevice(ctx); err != nil || read.Key.Default != "kept-model" {
			t.Errorf("%s, the models key reads %+v: %v", when, read, err)
		}
		if reviews, err := core.deliveryReviewSettings(ctx); err != nil || len(reviews.agents) != 1 || reviews.agents["lead"].Reviewer != (HarnessReviewer{Model: "auto", On: true}) {
			t.Errorf("%s, the reviewers read %+v: %v", when, reviews, err)
		}
	}
	check("with the store there")
	if read, err := core.ModelsKey(ctx); err != nil || read.Key.Default != "kept-model" {
		t.Errorf("with the store there, the models key for a remote model reads %+v: %v", read, err)
	}

	// a service that says it is down has answered, which lets no model go on by the key that was kept (store_no_answer.go)
	core.MemberReplica().evs.http.transport = wrapSidecarApiTransport(&evsTestTransport{
		handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			http.Error(response, "the store is down", http.StatusServiceUnavailable)
		}),
	})
	checkRun("with the store down")
	if read, err := core.ModelsKeyOnDevice(ctx); read != nil || !harnessStoreAway(err) {
		t.Errorf("with the store down, the models key reads %+v: %v", read, err)
	}
	if read, err := core.ModelsKey(ctx); read != nil || !harnessStoreAway(err) {
		t.Errorf("with the store down, the models key for a remote model reads %+v: %v", read, err)
	}
	// a restore needs no network (DESIGN §16.7)
	if read, err := core.modelsKeyHeld(ctx, (*MemberHarnessConfig).ReadStoreAway); err != nil || read.Key.Default != "kept-model" {
		t.Errorf("with the store down, a restore reads the models key as %+v: %v", read, err)
	}
	if reviews, err := core.deliveryReviewSettings(ctx); reviews != nil || !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Errorf("with the store down, the reviewers read %+v: %v", reviews, err)
	}

	unplugged := &testInstructionsUnplugged{}
	core.MemberReplica().evs.http.transport = wrapSidecarApiTransport(unplugged)
	check("with the store away")
	// a remote model needs the store's own word
	if read, err := core.ModelsKey(ctx); read != nil || !harnessStoreAway(err) {
		t.Errorf("with the store away, the models key for a remote model reads %+v: %v", read, err)
	}
	if unplugged.asks.Load() == 0 {
		t.Error("no read asked the store that is away")
	}

	store, err := core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	func() {
		store.stateLock.Lock()
		defer store.stateLock.Unlock()
		store.slow = true
	}()
	// a person's own look at the memory waits for the store's word, and a prompt does not
	if memory, err := core.HarnessMemory(ctx); memory != nil || !harnessStoreAway(err) {
		t.Errorf("the memory of a store that is away reads %+v: %v", memory, err)
	}
	func() {
		store.stateLock.Lock()
		defer store.stateLock.Unlock()
		store.slow = true
	}()
	if memory, err := core.promptHarnessMemory(ctx); memory != nil || !errors.Is(err, errHarnessConfigLate) {
		t.Errorf("a prompt's memory of a store that is slow reads %+v: %v", memory, err)
	}
}

// The prompt that opens a run goes on without the memory a slow store has not given: the store's answer comes only once
// the prompt has gone on, so a prompt that waited for it would hold both.
func TestHarnessPromptOpensBeforeASlowStoreGivesItsMemory(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1}`)
	store, err := world.core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	func() {
		store.stateLock.Lock()
		defer store.stateLock.Unlock()
		store.slow = true
	}()
	opened := make(chan struct{})
	world.vault.beforeRead = func(*protocol.EvsReadRequest) {
		select {
		case <-opened:
		case <-time.After(testScaled(30 * time.Second)):
			t.Error("the prompt waited for the memory of a store that is slow")
		}
	}
	agent := &harnessAgent{harness: &Harness{network: &harnessSidecarNetwork{sidecar: world.core}}, profile: HarnessProfileLocal}
	messages := []*HarnessPiMessage{}
	err = agent.recallMemory(t.Context(), &HarnessOrigin{Kind: HarnessOriginPerson}, "look at the build", &messages)
	close(opened)
	if err != nil || len(messages) != 0 {
		t.Errorf("the prompt opened with %d messages of memory, %v", len(messages), err)
	}
}

// The first change a member confirms files their vault through the Sidecar's own models store, so a new member's
// `ur models set` works before anything of theirs was recorded (MODEL-7): the store alone files nothing.
func TestSidecarFilesTheVaultOfAMembersFirstChange(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1}`)
	net, away := world.config, errors.New("the log is away")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: net.header(), RepoId: world.vault.repoId.Bytes(), DeletionId: NewId().Bytes(),
	})
	filed := []*protocol.RepoCreate{}
	world.core.MemberReplica().evs.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		if create, ok := body.(*protocol.RepoCreate); ok && signedType == bridge.SignedType_SIGNED_REPO_CREATE {
			filed = append(filed, create)
		}
		return away
	}
	allow := func(key *HarnessModelsKey) error { key.TeeOnly = true; return nil }
	if _, err := world.core.SetModelsKey(t.Context(), testMemberConfigConfirmed, allow); !errors.Is(err, ErrHarnessConfigNoVault) || !errors.Is(err, away) {
		t.Errorf("a new member's first change: %v", err)
	}
	if len(filed) != 1 || filed[0].GetKind() != protocol.RepoKind_REPO_KIND_VAULT {
		t.Errorf("a new member's first change filed %v, want one vault", filed)
	}
}
