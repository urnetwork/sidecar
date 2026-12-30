//go:build !sidecar_http && !js && !ios_extension

// The member's vault on a device that starts again and stands on the log it kept (record_vault_member.go): what that log
// lacks says nothing until the device has read on. The device's follower never runs here, so what the vault's keeper
// reads by itself is the only read.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One member's two devices and the keeper of their vault on the first, whose log ends where it was kept.
type testRecordVaultKept struct {
	*testConfigClientWorld
	memberId Id
	device   testConfigDevice
	other    testConfigDevice
	source   *testConfigCutProjection
	config   *ConfigClient
	clock    *evsTestClock
	member   *recordVaultMember
	// what the first device filed, in order, and what its next filings are refused with
	filed   []bridge.SignedType
	refusal error
}

func newTestRecordVaultKept(t *testing.T) *testRecordVaultKept {
	t.Helper()
	world := &testRecordVaultKept{testConfigClientWorld: newTestConfigClientWorld(t), clock: newEvsTestClock()}
	world.memberId, world.device = world.net.consentedMember("m")
	world.other = world.net.device("m second", world.memberId)
	world.net.admitDevice(world.device, world.other, 0)
	world.source = &testConfigCutProjection{reader: world.projection}
	world.config = world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Projection, args.beforeWork = world.source, testConfigNoFollower
	})
	world.read()

	// a host of the store that has the vault finished, and hasn't heard of what the log deleted since
	evs := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			return
		}
		body, err := proto.Marshal(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
		if err != nil {
			t.Error(err)
		}
		writer.Write(body)
	}), newEvsTestStore(t)).client
	evs.args.FileStatement = world.file
	evs.args.Config = func() GkmAuthView {
		if state := world.config.State(); state != nil {
			return state
		}
		return nil
	}
	writer := &recordWriter{sidecarId: world.device.sidecarId, store: newTestDnsMemoryStore(), clock: world.clock, log: NewNoopLogger(), wake: make(chan struct{}, 1),
		authFunc: func() RecordAuthView { return NewRecordAuthView(world.config.State()) }}
	member, err := newRecordVaultMember(&SidecarRecord{writer: writer}, world.config, evs, world.file, func(ctx context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	world.member = member
	return world
}

// Has the first device read the log to its end.
func (self *testRecordVaultKept) read() {
	self.t.Helper()
	self.publish()
	testConfigRollbackFollow(self.t, self.config, nil)
}

// Sequences a statement of signer's that the first device hasn't read.
func (self *testRecordVaultKept) post(signer testConfigDevice, signedType bridge.SignedType, body proto.Message) {
	self.t.Helper()
	self.net.mustPost(signer, signedType, body)
	self.publish()
	self.clock.advance(time.UnixMilli(self.net.timeMs).Sub(self.clock.Now()))
}

// The vault the other device makes.
func (self *testRecordVaultKept) makeVault() Id {
	self.t.Helper()
	vaultId := testConfigId("m vault")
	self.post(self.other, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: self.net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	return vaultId
}

// Puts the vault away by signer, for as long as it isn't restored.
func (self *testRecordVaultKept) putAway(signer testConfigDevice, vaultId Id) {
	self.t.Helper()
	self.post(signer, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: self.net.header(), RepoId: vaultId.Bytes(), DeletionId: testConfigId("m deletion").Bytes()})
}

// The first device's statements, as its poster files them: sequenced, and then read by it.
func (self *testRecordVaultKept) file(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
	self.filed = append(self.filed, signedType)
	if self.refusal != nil {
		return self.refusal
	}
	statement := proto.Clone(body)
	switch statement := statement.(type) {
	case *protocol.RepoCreate:
		statement.Header = self.net.header()
	case *protocol.RepoRestore:
		statement.Header = self.net.header()
	default:
		self.t.Errorf("the device filed %s", signedType)
	}
	verdict := self.net.post(self.device, signedType, statement)
	self.publish()
	return errors.Join(verdict.Refusal, self.config.CatchUp(ctx))
}

// A device that starts again on a log from before its member had a vault takes the one another device made since, and
// files none of its own beside it. A log it can't read says nothing either way.
func TestRecordVaultIsBegunOnlyAtTheLogsEnd(t *testing.T) {
	world := newTestRecordVaultKept(t)
	vaultId := world.makeVault()
	away := errors.New("the log is away")
	world.source.cutWith(away)
	if begun, err := world.member.vault.Ensure(t.Context()); !errors.Is(err, away) || begun != (Id{}) {
		t.Fatalf("while the log is away the vault is %s, %v", begun, err)
	}
	if journal, err := world.member.vault.readJournal(); err != nil || journal != nil {
		t.Fatalf("a vault was begun on a log that wasn't read: %+v, %v", journal, err)
	}
	world.source.cutWith(nil)
	if taken, err := world.member.vault.Ensure(t.Context()); err != nil || taken != vaultId {
		t.Fatalf("the member's vault is %s and the device takes %s, %v", vaultId, taken, err)
	}
	if len(world.filed) != 0 {
		t.Fatalf("the device filed %v beside its member's vault", world.filed)
	}
}

// A vault that another device put away since the log this one kept is that device's to restore, for as long as
// UnfinishedWait. Then this one begins the next.
func TestRecordVaultPutAwaySinceTheKeptLogIsLeftToItsDevice(t *testing.T) {
	world := newTestRecordVaultKept(t)
	world.putAway(world.other, world.makeVault())
	if begun, err := world.member.vault.Ensure(t.Context()); !errors.Is(err, errRecordVaultUnfinished) || len(world.filed) != 0 {
		t.Fatalf("right after another device put the vault away: %s, %v, filed %v", begun, err, world.filed)
	}
	world.clock.advance(world.member.settings.UnfinishedWait)
	world.refusal = errors.New("no vault is made in this test")
	if _, err := world.member.vault.Ensure(t.Context()); !errors.Is(err, world.refusal) || !slices.Equal(world.filed, []bridge.SignedType{bridge.SignedType_SIGNED_REPO_CREATE}) {
		t.Fatalf("once the wait is over: %v, filed %v", err, world.filed)
	}
}

// A device put a vault away just as another finished it, and stopped before it heard so. It starts again on a log from
// before its own RepoDelete, at a host of the store that hasn't heard of that either and has the vault as active. It
// doesn't take that for a RepoDelete that never landed: the vault, and the chats in it, would be gone after 7 days.
func TestRecordVaultPutAwayByThisDeviceIsRestoredAfterAStop(t *testing.T) {
	world := newTestRecordVaultKept(t)
	vaultId := world.makeVault()
	world.post(world.device, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{Header: world.net.header(), RepoId: vaultId.Bytes(),
		SidecarId: world.device.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD})
	world.read()
	if err := world.member.replacing.keep(vaultId); err != nil {
		t.Fatal(err)
	}
	world.putAway(world.device, vaultId)

	if err := world.member.tend(t.Context()); !errors.Is(err, errRecordVaultUnfinished) {
		t.Errorf("the look that finds its own RepoDelete in the log: %v", err)
	}
	if kept, err := world.member.replacing.read(); err != nil || kept != vaultId {
		t.Errorf("the device no longer knows that it put %s away: %s, %v", vaultId, kept, err)
	}
	if err := world.member.tend(t.Context()); err != nil {
		t.Errorf("the look after it: %v", err)
	}
	if deletion := world.config.State().Repo(vaultId).GetDeletion(); deletion.GetDeletedAt() == 0 || deletion.GetRestoredAt() == 0 {
		t.Errorf("the vault stays put away: %v", deletion)
	}
	if !slices.Equal(world.filed, []bridge.SignedType{bridge.SignedType_SIGNED_REPO_RESTORE}) {
		t.Errorf("the device filed %v", world.filed)
	}
	if kept, err := world.member.replacing.read(); err != nil || kept != (Id{}) {
		t.Errorf("the restored vault is still named as put away: %s, %v", kept, err)
	}
}
