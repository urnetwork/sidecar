//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// Device revocations through the wizard installed on an enrolled Sidecar. The vault, provider and log are local.
package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member's complete stack listing, or an unavailable listing even though a device credential still reads.
type cloudRemovalTestStore struct {
	records     map[Id]*CloudStackRecord
	unavailable bool
}

// Lists all stacks on this member's device.
func (self *cloudRemovalTestStore) cloudStackIds(ctx context.Context) ([]Id, error) {
	if self.unavailable {
		return nil, errors.New("synthetic stale vault")
	}
	var ids []Id
	for id := range self.records {
		ids = append(ids, id)
	}
	return ids, ctx.Err()
}

// Reads an independent copy, as from the member's vault.
func (self *cloudRemovalTestStore) Read(ctx context.Context, id Id) (*CloudStackRead, error) {
	read := &CloudStackRead{StackId: id}
	if record := self.records[id]; record != nil {
		read.Record = cloneCloudStackRecord(record)
	}
	return read, ctx.Err()
}

// Keeps the signed-in device's public fingerprint.
func (self *cloudRemovalTestStore) Write(ctx context.Context, read *CloudStackRead, record *CloudStackRecord) (*CloudStackRead, error) {
	self.records[read.StackId] = cloneCloudStackRecord(record)
	return self.Read(ctx, read.StackId)
}

// A provider that distinguishes a refused credential, an unperformed removal and a lost reply.
type cloudRemovalTestAdapter struct {
	*testCloudAdapter
	trusted map[string]bool
	removed []string
	reads   int
	refuse  bool
	ignored bool
	lost    bool
	onRead  func()
}

// Checks the actual provider state.
func (self *cloudRemovalTestAdapter) cloudIdentityPresent(ctx context.Context, stack *CloudStackResources, digest string) (bool, error) {
	self.reads++
	if self.onRead != nil {
		self.onRead()
	}
	if self.refuse {
		return false, cloudRefusal(CloudCodeAccessRemoved, "synthetic private provider error")
	}
	return self.trusted[digest], ctx.Err()
}

// Removes one trust record, sometimes losing the reply or claiming success without applying it.
func (self *cloudRemovalTestAdapter) RemoveIdentity(ctx context.Context, stack *CloudStackResources, digest string) error {
	self.removed = append(self.removed, digest)
	if !self.ignored {
		delete(self.trusted, digest)
	}
	if self.lost {
		return errors.New("synthetic lost reply")
	}
	return ctx.Err()
}

// Reauthorization after credential refusal.
func (self *cloudRemovalTestAdapter) EndSignIn(ctx context.Context, start *CloudSignInStart, answer string) (*CloudCredential, error) {
	if self.refuse {
		return nil, cloudRefusal(CloudCodeAccessRemoved, "synthetic private provider error")
	}
	credential, err := self.testCloudAdapter.EndSignIn(ctx, start, answer)
	if credential != nil {
		credential.Region = "us-central1"
	}
	return credential, err
}

// An enrolled caller, one revoked device, one other standing device and a known revoked orphan.
type cloudRemovalTestHost struct {
	*revokeTestWorld
	wizard     *CloudWizard
	store      *cloudRemovalTestStore
	adapter    *cloudRemovalTestAdapter
	credential *CloudCredential
	target     string
	orphan     string
	kept       string
}

// Attaches the local stand-ins at the wizard factory and gives the caller a credential in its enrolled keychain.
func newCloudRemovalTestHost(t *testing.T) *cloudRemovalTestHost {
	t.Helper()
	world := newCloudRevokeTestWorld(t)
	world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = world.n })
	other, orphan := NewId(), NewId()
	world.admit(other, world.memberId, 2)
	world.admit(orphan, world.memberId, 4)
	world.editRow(orphan, func(row *bridge.SidecarRow) { row.RevokedAt = world.n - 1 })
	t.Cleanup(world.sidecar.InstallRevokeEffects(newRevokeTestEffects()))
	adapter := &cloudRemovalTestAdapter{testCloudAdapter: newTestCloudAdapter(CloudGcp), trusted: map[string]bool{}}
	wizard, err := world.sidecar.NewCloudWizardOn(&CloudWizardHostArgs{Adapters: map[string]CloudAdapter{CloudGcp: adapter}})
	if err != nil {
		t.Fatal(err)
	}
	id := NewId()
	identity, err := wizard.args.Keyring.Identity(id, world.selfId, true)
	if err != nil {
		t.Fatal(err)
	}
	credential := &CloudCredential{Cloud: CloudGcp, StackId: id, Account: "synthetic-project", Region: "us-central1", Identifiers: map[string]string{"pool": "ur-pool"}}
	if err := wizard.args.Credentials.Put(credential); err != nil {
		t.Fatal(err)
	}
	host := &cloudRemovalTestHost{revokeTestWorld: world, wizard: wizard, adapter: adapter, credential: credential, target: strings.Repeat("a", 64), orphan: strings.Repeat("b", 64), kept: strings.Repeat("c", 64)}
	record := &CloudStackRecord{Version: cloudStackVersion, StackId: id, Cloud: CloudGcp, Kind: CloudKindIndexer, Region: credential.Region, Shape: "cpu-2", Step: CloudStepDesignate, CreatorSidecarId: world.selfId,
		Resources: &CloudStackResources{StackId: id, Cloud: CloudGcp, Account: credential.Account, Region: credential.Region, Names: map[string]string{"pool": "ur-pool"}},
		Devices: []CloudStackDevice{
			{SidecarId: world.selfId, CertificateSha256: identity.CertificateSha256},
			{SidecarId: world.otherId, CertificateSha256: host.target},
			{SidecarId: other, CertificateSha256: host.kept},
			{SidecarId: orphan, CertificateSha256: host.orphan},
		},
	}
	for _, device := range record.Devices {
		adapter.trusted[device.CertificateSha256] = true
	}
	host.store = &cloudRemovalTestStore{records: map[Id]*CloudStackRecord{id: record}}
	wizard.args.Stacks = host.store
	return host
}

// Confirms the retry the preview offered, leaving the standing revocation unchanged.
func (self *cloudRemovalTestHost) retry(t *testing.T) {
	t.Helper()
	plan := cloudRevokeTestPreview(t, self.revokeTestWorld, true)
	if _, err := self.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(self.deltaApi.postsSoFar()) != 0 {
		t.Fatal("a cloud-only retry rewrote the standing revocation")
	}
}

// An acknowledgement alone cannot close access. Confirmation survives re-opening the wizard but never a changed scope.
func TestCloudRevokeHostChecksProviderAndBindsReceipt(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	host.adapter.ignored = true
	host.retry(t)
	if len(host.adapter.removed) == 0 {
		t.Fatal("confirmed cleanup did not attempt removal")
	}
	host.adapter.ignored = false
	host.adapter.lost = true
	host.retry(t)
	if host.adapter.trusted[host.target] || host.adapter.trusted[host.orphan] || !host.adapter.trusted[host.kept] || len(host.adapter.trusted) != 2 {
		t.Fatalf("provider removed the wrong device identities %v", host.adapter.removed)
	}
	reads := host.adapter.reads
	wizard, err := host.sidecar.NewCloudWizardOn(&CloudWizardHostArgs{Adapters: map[string]CloudAdapter{CloudGcp: host.adapter}})
	if err != nil {
		t.Fatal(err)
	}
	wizard.args.Stacks = host.store
	cloudRevokeTestPreview(t, host.revokeTestWorld, false)
	record := host.store.records[host.credential.StackId]
	record.Resources.Names["pool"] = "another"
	cloudRevokeTestPreview(t, host.revokeTestWorld, true)
	record.Resources.Names["pool"] = "ur-pool"
	host.store.unavailable = true
	cloudRevokeTestPreview(t, host.revokeTestWorld, true)
	host.store.unavailable = false
	host.credential.Identifiers["other"] = "changed"
	if err := wizard.args.Credentials.Put(host.credential); err != nil {
		t.Fatal(err)
	}
	cloudRevokeTestPreview(t, host.revokeTestWorld, true)
	if host.adapter.reads != reads {
		t.Fatal("a preview made a provider call")
	}
	host.retry(t)
	cloudRevokeTestPreview(t, host.revokeTestWorld, false)
	host.apply(nil)
	cloudRevokeTestPreview(t, host.revokeTestWorld, true)
}

// A credential without a readable stack, a conflicting owner, or an unreadable listing cannot authorize any removal.
func TestCloudRevokeHostRequiresCompleteInventory(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	record := host.store.records[host.credential.StackId]
	host.store.unavailable = true
	host.retry(t)
	host.store.unavailable = false
	duplicate := record.Devices[2]
	duplicate.CertificateSha256 = host.target
	record.Devices = append(record.Devices, duplicate)
	host.retry(t)
	record.Devices = record.Devices[:len(record.Devices)-1]
	original := record.Devices[2].SidecarId
	record.Devices[2].SidecarId = NewId()
	host.retry(t)
	record.Devices[2].SidecarId = original
	extra := *host.credential
	extra.StackId = NewId()
	if err := host.wizard.args.Credentials.Put(&extra); err != nil {
		t.Fatal(err)
	}
	host.retry(t)
	if err := host.wizard.args.Credentials.Delete(extra.StackId); err != nil {
		t.Fatal(err)
	}
	if err := host.wizard.args.Credentials.Delete(record.StackId); err != nil {
		t.Fatal(err)
	}
	host.retry(t)
	if host.adapter.reads != 0 || len(host.adapter.removed) != 0 {
		t.Fatal("provider contacted with incomplete inventory")
	}
	if err := host.wizard.args.Credentials.Put(host.credential); err != nil {
		t.Fatal(err)
	}
	host.retry(t)
	cloudRevokeTestPreview(t, host.revokeTestWorld, false)
}

// Authority, cancellation and the complete inventory are checked again after a provider lookup before removing anything.
func TestCloudRevokeHostRechecksBetweenProviderCalls(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	host.adapter.onRead = func() { host.store.unavailable = true }
	host.retry(t)
	host.store.unavailable = false
	host.adapter.onRead = func() { host.apply(nil) }
	host.retry(t)
	effects, _, _ := host.sidecar.cloudRevokeEffects(host.sidecar.cloudRevokeEnrollment())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	host.adapter.onRead = cancel
	attempt := CloudRevokeAttempt{NetworkId: host.sidecar.currentIdentity().NetworkId, SidecarId: host.otherId, RevokedAt: host.n - 1}
	if effects == nil || effects.RevokeCloudAccess(ctx, attempt) == nil || ctx.Err() == nil {
		t.Fatal("cleanup ignored cancellation during lookup")
	}
	if len(host.adapter.removed) != 0 {
		t.Fatal("a changed scope authorized removal")
	}
	cloudRevokeTestPreview(t, host.revokeTestWorld, true)
}

// A refusal offers explicit sign-in without exposing provider details, opening a browser or weakening VM errors.
func TestCloudRevokeHostOffersExplicitSignIn(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	host.adapter.refuse = true
	effects, _, _ := host.sidecar.cloudRevokeEffects(host.sidecar.cloudRevokeEnrollment())
	if effects == nil {
		t.Fatal("the enrolled wizard did not install a cloud cleanup effect")
	}
	attempt := CloudRevokeAttempt{NetworkId: host.sidecar.currentIdentity().NetworkId, SidecarId: host.otherId, RevokedAt: host.n}
	err := effects.RevokeCloudAccess(t.Context(), attempt)
	if CloudErrorCode(err) != CloudCodeSignIn || strings.Contains(err.Error(), "synthetic private") || len(host.wizard.signIns) != 0 {
		t.Fatalf("refused cleanup returned %v", err)
	}
	cloudRevokeTestPreview(t, host.revokeTestWorld, true)
}

// A real reauthorization answer refused by the provider leaves the same explicit sign-in offer.
func TestCloudRevokeHostSignInRefusal(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	host.adapter.refuse = true
	start, err := host.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{Cloud: CloudGcp, StackId: host.credential.StackId, Region: host.credential.Region})
	if err != nil {
		t.Fatal(err)
	}
	_, err = host.wizard.SignInEnd(t.Context(), start.SignInId, "approved")
	if CloudErrorCode(err) != CloudCodeSignIn || strings.Contains(err.Error(), "synthetic private") {
		t.Fatalf("refused reauthorization returned %v", err)
	}
}

// When a second device signs in, the member vault must retain that device's fingerprint for later revocations.
func TestCloudRevokeHostRecordsSignedInIdentity(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	record := host.store.records[host.credential.StackId]
	own := record.Devices[0]
	record.Devices = slices.Clone(record.Devices[1:])
	record.CreatorSidecarId = record.Devices[0].SidecarId
	start, err := host.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{Cloud: CloudGcp, StackId: record.StackId, Region: record.Region})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.wizard.SignInEnd(t.Context(), start.SignInId, "approved"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(host.store.records[record.StackId].Devices, own) {
		t.Fatal("sign-in did not record this device's stack certificate")
	}
}

// A member vault that refuses a cached listing or a cached version during confirmation.
type cloudRemovalTestVault struct {
	*testEnclaveVault
	malformed bool
	offline   bool
}

// Lists the stack records by the authenticated directory name.
func (self *cloudRemovalTestVault) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if !args.Fresh || !args.NoWait || args.Path != "cloud" {
		return nil, ErrCloudStackUnreadable
	}
	listing := &EvsListing{Path: args.Path}
	if self.offline {
		listing.Offline = &EvsOfflineRead{}
	}
	for path := range self.paths {
		name := strings.TrimPrefix(path, "cloud/")
		if self.malformed {
			name = "missing-id.json"
		}
		listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
	}
	return listing, ctx.Err()
}

// Reads only a fresh history for cleanup.
func (self *cloudRemovalTestVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if !args.Fresh || !args.NoWait {
		return nil, ErrCloudStackUnreadable
	}
	return self.testEnclaveVault.History(ctx, args)
}

// Requires a fresh read of the exact version.
func (self *cloudRemovalTestVault) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if !args.Fresh || !args.NoWait || args.Version == 0 {
		return nil, ErrCloudStackUnreadable
	}
	return self.testEnclaveVault.ReadHead(ctx, args, out)
}

// The test host's stack record in a member vault this device reads through the vault store.
func (self *cloudRemovalTestHost) useVault(t *testing.T) (*testEnclaveStoreWorld, *cloudRemovalTestVault) {
	t.Helper()
	host := self
	world := newTestEnclaveStoreWorld()
	world.authority.members[host.selfId] = host.memberId
	world.authority.consented[host.selfId] = true
	world.authority.vaults[host.memberId] = world.vaultId
	vault := &cloudRemovalTestVault{testEnclaveVault: world.vault}
	stacks, err := NewCloudVaultStackStore(&CloudVaultStackStoreArgs{
		Self:      func() (Id, error) { return host.selfId, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return world.authority, nil },
		Vault: func(id Id) MemberHarnessConfigVault {
			if id != world.vaultId {
				t.Fatal("foreign vault")
			}
			return vault
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	host.wizard.args.Stacks = stacks
	return world, vault
}

// A verified complete listing can confirm access removal. A stale, malformed, or newly unauthorized head cannot.
func TestCloudRevokeHostMemberVault(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	world, vault := host.useVault(t)
	record := host.store.records[host.credential.StackId]
	data, err := marshalCloudStackRecord(record, host.wizard.settings)
	if err != nil {
		t.Fatal(err)
	}
	path := CloudStackPath(record.StackId)
	vault.put(path, host.selfId, data)
	vault.offline = true
	host.retry(t)
	vault.offline = false
	vault.malformed = true
	host.retry(t)
	vault.malformed = false
	if host.adapter.reads != 0 {
		t.Fatal("a stale or malformed listing authorized a call")
	}
	host.retry(t)
	cloudRevokeTestPreview(t, host.revokeTestWorld, false)
	vault.put(path, world.other, data)
	cloudRevokeTestPreview(t, host.revokeTestWorld, true)
	reads := host.adapter.reads
	host.retry(t)
	if host.adapter.reads != reads {
		t.Fatal("an unauthorized newest writer permitted cleanup")
	}
}

// The removed device wrote the record last, as a phone that had just signed in to the computer's machine does: its access
// ends all the same. What it signed on the state that removed it, or a record that leaves itself out, ends nothing.
func TestCloudRevokeHostRecordOfRemovedWriter(t *testing.T) {
	const removedAt = 7
	for _, c := range []struct {
		name         string
		authPosition uint64
		omits        bool
		ends         bool
	}{
		{name: "written before its removal", authPosition: removedAt - 1, ends: true},
		{name: "written on the state that removed it", authPosition: removedAt},
		{name: "a record that leaves its writer out", authPosition: removedAt - 1, omits: true},
	} {
		host := newCloudRemovalTestHost(t)
		world, vault := host.useVault(t)
		world.authority.members[host.otherId] = host.memberId
		world.authority.removedAt = map[Id]uint64{host.otherId: removedAt}
		record := cloneCloudStackRecord(host.store.records[host.credential.StackId])
		if c.omits {
			record.Devices = slices.DeleteFunc(record.Devices, func(device CloudStackDevice) bool { return device.SidecarId == host.otherId })
		}
		data, err := marshalCloudStackRecord(record, host.wizard.settings)
		if err != nil {
			t.Fatal(err)
		}
		path := CloudStackPath(record.StackId)
		vault.put(path, host.otherId, data)
		vault.paths[path][0].authPosition = c.authPosition
		host.retry(t)
		if ended := !host.adapter.trusted[host.target]; ended != c.ends || c.ends && !host.adapter.trusted[host.kept] {
			t.Errorf("%s: the removed device's access ended: %v, want %v", c.name, ended, c.ends)
		}
		cloudRevokeTestPreview(t, host.revokeTestWorld, !c.ends)
	}
}

// An explicit sign-in hint stands alongside the one cloud access item and leaves the original plan unchanged.
func TestCloudRevokeHostScopedSignInHint(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	original := cloudRevokeTestPreview(t, host.revokeTestWorld, true)
	expect := func(want bool) {
		t.Helper()
		plan := cloudRevokeTestPreview(t, host.revokeTestWorld, true)
		if original.PlanId != plan.PlanId || original.Signatures != plan.Signatures || original.Presence != plan.Presence {
			t.Fatal("a hint changed the revocation")
		}
		found := false
		for _, item := range NewDaemonDeviceRevokePlan(plan).Items {
			if item.Kind == "cloud_sign_in" {
				if found || item.Effect != DeviceRevokeEffectStands || item.Position != host.n || item.Id != hex.EncodeToString(host.otherId[:]) || item.Name != "CLOUD_SIGN_IN · Sign in on this device and retry" {
					t.Fatalf("wrong sign-in hint %+v", item)
				}
				found = true
			}
		}
		if found != want {
			t.Fatalf("sign-in hint present = %t, want %t", found, want)
		}
	}
	expect(false)
	host.adapter.refuse = true
	host.retry(t)
	reads := host.adapter.reads
	expect(true)
	host.store.unavailable = true
	expect(false)
	host.store.unavailable = false
	host.credential.Identifiers["changed"] = "changed"
	if err := host.wizard.args.Credentials.Put(host.credential); err != nil {
		t.Fatal(err)
	}
	expect(false)
	if err := host.wizard.args.Credentials.Delete(host.credential.StackId); err != nil {
		t.Fatal(err)
	}
	expect(true)
	host.store.unavailable = true
	expect(false)
	if host.adapter.reads != reads || len(host.wizard.signIns) != 0 {
		t.Fatal("a preview contacted the provider or started a sign-in")
	}
	host.store.unavailable = false
	if err := host.wizard.args.Credentials.Put(host.credential); err != nil {
		t.Fatal(err)
	}
	delete(host.credential.Identifiers, "changed")
	if err := host.wizard.args.Credentials.Put(host.credential); err != nil {
		t.Fatal(err)
	}
	host.retry(t)
	expect(true)
	host.adapter.refuse = false
	start, err := host.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{Cloud: CloudGcp, StackId: host.credential.StackId, Region: host.credential.Region})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.wizard.SignInEnd(t.Context(), start.SignInId, "approved"); err != nil {
		t.Fatal(err)
	}
	expect(false)
}

// The host coexists with local effects, defers to the installed cloud handler and respects its uninstall token.
func TestCloudRevokeHostPreservesInstalledHandlers(t *testing.T) {
	host := newCloudRemovalTestHost(t)
	core := host.sidecar
	local := newRevokeTestEffects()
	stop := core.InstallRevokeEffects(local)
	wizard, err := core.NewCloudWizardOn(&CloudWizardHostArgs{Adapters: map[string]CloudAdapter{CloudGcp: host.adapter}})
	if err != nil {
		t.Fatal(err)
	}
	wizard.args.Stacks = host.store
	core.runRevokeEffects(t.Context(), host.otherId, host.authority.Pin())
	calls, positions := local.snapshot()
	if !slices.Equal(calls, []string{"commit", "track"}) || !slices.Equal(positions, []uint64{host.n}) {
		t.Fatal("the enrolled host displaced local handlers")
	}
	stop()
	if core.revokePlans.effects != nil {
		t.Fatal("local uninstall did not remove the original effects")
	}
	explicit := &cloudRevokeTestEffects{revokeTestEffects: newRevokeTestEffects()}
	remove := core.InstallRevokeEffects(explicit)
	wizard, err = core.NewCloudWizardOn(&CloudWizardHostArgs{Adapters: map[string]CloudAdapter{CloudGcp: host.adapter}})
	if err != nil {
		t.Fatal(err)
	}
	wizard.args.Stacks = host.store
	effects, _, _ := core.cloudRevokeEffects(core.cloudRevokeEnrollment())
	if effects != explicit {
		t.Fatal("the enrolled host displaced explicit cloud effects")
	}
	remove()
	effects, _, _ = core.cloudRevokeEffects(core.cloudRevokeEnrollment())
	if effects == nil || effects == explicit {
		t.Fatal("no enrolled host after uninstalling the explicit effect")
	}
	host.retry(t)
	cloudRevokeTestPreview(t, host.revokeTestWorld, false)
}

// Before the wizard has ever opened in this process, an enrolled native
// installation can restore its revocation host without provider operations.
func TestCloudRevokeHostAtStartup(t *testing.T) {
	if prepareCloudRevokeHost == nil {
		t.Fatal("missing native revocation hook")
	}
	core := newCloudRevokeTestWorld(t).sidecar
	enrollment := core.cloudRevokeEnrollment()
	if enrollment.identity == nil {
		t.Fatal("expected a committed enrollment")
	}
	if effects, _, known := core.cloudRevokeEffects(enrollment); effects != nil || known {
		t.Fatal("fresh enrollment already has cloud effects")
	}
	prepareCloudRevokeHost(core, enrollment)
	first, version, known := core.cloudRevokeEffects(enrollment)
	host, ok := first.(*cloudRevokeHost)
	if !ok || host == nil || !known || !host.enrollment.matches(enrollment) {
		t.Fatal("native host missing from the enrolled selection")
	}
	prepareCloudRevokeHost(core, enrollment)
	if next, current, known := core.cloudRevokeEffects(enrollment); next != first || current != version || !known {
		t.Fatal("repeated preparation replaced an installed host")
	}
}
