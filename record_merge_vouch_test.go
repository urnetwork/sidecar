//go:build !sidecar_http && !ios_extension

// Who stands for a vault's merged history (record_merge_vouch.go) and when a device looks (sidecar_moved_again.go): what
// a merge stream owes once its signer goes, on what proof this device vouches for it, and that it asks a vault again as
// a device ends, with no base held for it. Synthetic values only.

package sidecar

import (
	"bytes"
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

// A vault that holds one merge stream and nothing else, as evs would serve it: calls it answers none of have no part here.
type testMergeVouchStreams struct {
	RecordStreams
	RecordMergeStreams
	head       RecordMergeHead
	vouchCount int
}

func (self *testMergeVouchStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return nil, nil
}

func (self *testMergeVouchStreams) ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error) {
	return nil, nil
}

func (self *testMergeVouchStreams) MergedStreams(ctx context.Context, repoId Id) ([]*RecordMergeHead, error) {
	head := self.head
	return []*RecordMergeHead{&head}, nil
}

func (self *testMergeVouchStreams) VouchMerged(ctx context.Context, repoId Id, ingesterSidecarId Id, migrationId Id, moved []byte) error {
	if ingesterSidecarId != self.head.SidecarId || migrationId != self.head.MigrationId {
		return errors.New("a vouch for another stream")
	}
	self.vouchCount += 1
	self.head.Vouches = append(self.head.Vouches, moved)
	return nil
}

// A state in which each of admins administers every log.
type testMergeVouchAuth struct {
	RecordAuthUnavailable
	keys   map[Id][]byte
	admins []Id
}

func (self *testMergeVouchAuth) Pin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: 7, Chain: evsTestBytes("auth chain", 32)}
}

func (self *testMergeVouchAuth) Reads(repoId Id, sidecarId Id) bool { return true }

func (self *testMergeVouchAuth) IdentityKey(sidecarId Id) []byte { return self.keys[sidecarId] }

func (self *testMergeVouchAuth) Admins(repoId Id, sidecarId Id) bool {
	return slices.Contains(self.admins, sidecarId)
}

// One device of a member whose phone merged a vault into theirs.
type testMergeVouch struct {
	t       *testing.T
	logId   Id
	phone   *evsTestSigner
	laptop  *evsTestSigner
	auth    *testMergeVouchAuth
	streams *testMergeVouchStreams
	reader  *RecordReader
	voucher *recordMergeVoucher
}

func newTestMergeVouch(t *testing.T) *testMergeVouch {
	t.Helper()
	test := &testMergeVouch{t: t, logId: evsTestId("vault"), phone: newEvsTestSigner("phone"), laptop: newEvsTestSigner("laptop")}
	test.auth = &testMergeVouchAuth{
		keys:   map[Id][]byte{test.phone.sidecarId: test.phone.publicKey(), test.laptop.sidecarId: test.laptop.publicKey()},
		admins: []Id{test.phone.sidecarId, test.laptop.sidecarId},
	}
	test.streams = &testMergeVouchStreams{head: RecordMergeHead{
		SidecarId: test.phone.sidecarId, MigrationId: evsTestId("migration"), Version: 3,
		Chain: evsTestBytes("stream chain", 32), RefId: evsTestId("merge stream"),
	}}
	test.streams.head.Moved = test.moved(test.phone, test.streams.head.Version)
	streams, auth := func() RecordStreams { return test.streams }, func() RecordAuthView { return test.auth }
	test.reader = NewRecordReader(&RecordReaderArgs{
		SidecarId: test.laptop.sidecarId, Store: newEvsTestStore(t), Streams: streams, Auth: auth, Settings: DefaultSidecarSettings().Record,
	})
	test.voucher = &recordMergeVoucher{streams: streams, auth: auth, reader: test.reader, sign: test.laptop.sign}
	return test
}

// signer's EvsMoved of the stream at version.
func (self *testMergeVouch) moved(signer *evsTestSigner, version uint64) []byte {
	self.t.Helper()
	head := &self.streams.head
	moved, err := SignEvsMoved(signer.sign, &EvsMovedArgs{
		RepoId: self.logId, RefId: head.RefId, Version: version, Chain: [32]byte(head.Chain), MigrationId: head.MigrationId,
		SourceGenesisSha256: evsTestBytes("source Genesis", 32),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return moved
}

func (self *testMergeVouch) look(leavingIds ...Id) ([]Id, []*EvsMovedOwed) {
	self.t.Helper()
	signerIds, owed, err := self.voucher.lookMergedStreams(self.t.Context(), self.logId, leavingIds)
	if err != nil {
		self.t.Fatal(err)
	}
	return signerIds, owed
}

// The device that merged a vault is about to go: another vouches for the very boundary it signed, at a pin of its own,
// and after that nothing is owed, neither before the first is gone nor after.
func TestAMergedVaultIsVouchedForBeforeItsSignerGoes(t *testing.T) {
	test := newTestMergeVouch(t)
	phoneId, laptopId := test.phone.sidecarId, test.laptop.sidecarId
	if signerIds, owed := test.look(); !slices.Equal(signerIds, []Id{phoneId}) || len(owed) != 0 {
		t.Fatalf("while the phone stands %v sign and %d are owed", signerIds, len(owed))
	}
	signerIds, owed := test.look(phoneId)
	if !slices.Equal(signerIds, []Id{phoneId}) || len(owed) != 1 || owed[0].Err != nil || owed[0].SignerId != phoneId || owed[0].RefId != test.streams.head.RefId {
		t.Fatalf("as the phone goes %v sign and %+v is owed", signerIds, owed)
	}
	if err := owed[0].vouch(t.Context(), test.auth.Pin()); err != nil || test.streams.vouchCount != 1 {
		t.Fatalf("vouched %d times: %v", test.streams.vouchCount, err)
	}
	_, closed, err := recordMergeClosed(test.logId, &test.streams.head)
	if err != nil {
		t.Fatal(err)
	}
	_, vouched, err := parseEvsMoved(test.streams.head.Vouches[0])
	if err != nil || !recordMergeSameBoundary(closed, vouched) || vouched.SignerId != laptopId || !proto.Equal(vouched.Auth, test.auth.Pin()) {
		t.Fatalf("the vouch names %+v: %v", vouched, err)
	}
	if signerIds, owed := test.look(phoneId); !slices.Equal(signerIds, []Id{laptopId}) || len(owed) != 0 {
		t.Fatalf("once vouched for %v sign and %d are owed", signerIds, len(owed))
	}
	test.auth.admins = []Id{laptopId}
	if signerIds, owed := test.look(); !slices.Equal(signerIds, []Id{laptopId}) || len(owed) != 0 {
		t.Fatalf("with the phone gone %v sign and %d are owed", signerIds, len(owed))
	}
}

// Once nobody stands for a merge stream, a device vouches for it only where its own reader took it to that very head
// before, which its pin tells after a restart; and a state that no log gives yet proves nothing at all.
func TestAMergedVaultIsVouchedForOnlyByADeviceThatReadIt(t *testing.T) {
	test := newTestMergeVouch(t)
	test.auth.admins = []Id{test.laptop.sidecarId}
	if _, owed := test.look(); len(owed) != 1 || !errors.Is(owed[0].Err, ErrEvsMovedUnproven) {
		t.Fatalf("a device that never read the entries has %+v owed", owed)
	}
	head := &test.streams.head
	log := test.reader.readLog(test.logId)
	streamId := RecordMergeStreamId(head.SidecarId, head.MigrationId)
	log.pins.streamVersions[streamId] = head.Version - 1
	if _, owed := test.look(); len(owed) != 1 || !errors.Is(owed[0].Err, ErrEvsMovedUnproven) {
		t.Fatalf("a device that read an earlier head has %+v owed", owed)
	}
	log.streamVersions[streamId] = head.Version
	if _, owed := test.look(); len(owed) != 1 || owed[0].Err != nil {
		t.Fatalf("a device that read the entries has %+v owed", owed)
	}
	test.voucher.auth = func() RecordAuthView { return RecordAuthUnavailable{} }
	if _, _, err := test.voucher.lookMergedStreams(t.Context(), test.logId, nil); !errors.Is(err, ErrEvsNoConfig) {
		t.Fatalf("a look with no state: %v", err)
	}
}

// A reader takes a vouch for what it is: one of another boundary, of a device that administers nothing, or whose
// signature is not its signer's leaves the stream with nobody who stands for it.
func TestAMergeStreamTakesNoVouchButARepoAdminsOwn(t *testing.T) {
	test := newTestMergeVouch(t)
	stranger := newEvsTestSigner("a device with no say")
	test.auth.keys[stranger.sidecarId] = stranger.publicKey()
	test.auth.admins = []Id{test.laptop.sidecarId}
	forged := &bridge.Signed{}
	if err := proto.Unmarshal(test.moved(stranger, test.streams.head.Version), forged); err != nil {
		t.Fatal(err)
	}
	forged.SignerId = test.laptop.sidecarId.Bytes()
	forgedBytes, err := proto.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	boundaryOf := func(vouches ...[]byte) error {
		head := test.streams.head
		head.Vouches = vouches
		_, _, err := recordMergeBoundary(test.auth, test.logId, &head)
		return err
	}
	for name, vouch := range map[string][]byte{
		"none":                nil,
		"no Signed":           []byte("no Signed"),
		"of another head":     test.moved(test.laptop, test.streams.head.Version+1),
		"by a stranger":       test.moved(stranger, test.streams.head.Version),
		"in an admin's name":  forgedBytes,
		"by the one who left": test.moved(test.phone, test.streams.head.Version),
	} {
		if err := boundaryOf(vouch); !errors.Is(err, errRecordMergeUnvouched) || !errors.Is(err, ErrRecordEntryRefused) {
			t.Errorf("a vouch %s: %v", name, err)
		}
	}
	if err := boundaryOf(forgedBytes, test.moved(test.laptop, test.streams.head.Version)); err != nil {
		t.Errorf("a repo admin's own beside a forged one: %v", err)
	}
}

// evs's answer for a vault that no merge made: active, and nothing of its merge streams.
type testMergeVouchVault struct {
	t      *testing.T
	repoId Id
}

func (self *testMergeVouchVault) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet || request.URL.Path != "/evs/v1/repos/"+evsUrlId(self.repoId) {
		self.t.Errorf("%s %s", request.Method, request.URL.Path)
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	reply, err := proto.Marshal(&protocol.EvsRepoObject{
		RepoId: self.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT, State: protocol.EvsRepoState_EVS_REPO_ACTIVE, Format: EvsRepoFormat2,
	})
	if err != nil {
		self.t.Error(err)
	}
	writer.WriteHeader(http.StatusOK)
	writer.Write(reply)
}

// A look at a vault asks the record for its merge streams, and says that it has to come again while no record is bound;
// what is owed there is signed by the record's vouch, none of it sent to the migrate route.
func TestALookAtAVaultAsksTheRecord(t *testing.T) {
	test := newTestMergeVouch(t)
	config := &evsTestConfig{
		identityKeys: test.auth.keys, repo: &protocol.AclRepo{RepoId: test.logId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL},
		rows: map[Id]*bridge.SidecarRow{},
	}
	for _, signer := range []*evsTestSigner{test.phone, test.laptop} {
		config.repo.Admins = append(config.repo.Admins, &protocol.AclRepoAdminRow{SidecarId: signer.sidecarId.Bytes()})
		config.rows[signer.sidecarId] = &bridge.SidecarRow{SidecarId: signer.sidecarId.Bytes()}
	}
	client := newEvsTestClient(t, &testMergeVouchVault{t: t, repoId: test.logId}, newEvsTestStore(t)).client
	client.args.Config = func() GkmAuthView { return config }
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: test.laptop.sidecarId, ClientId: evsTestId("client")}
	client.args.Identity = func() *SidecarIdentity { return identity }
	leavingIds := []Id{test.phone.sidecarId}
	look, err := client.Repo(test.logId).lookMoved(t.Context(), leavingIds)
	if err != nil || !look.vault || !look.unbound || len(look.owed) != 0 {
		t.Fatalf("a look before the record is bound: %+v, %v", look, err)
	}
	client.movedAgain.bindRecords(test.voucher)
	look, err = client.Repo(test.logId).lookMoved(t.Context(), leavingIds)
	if err != nil || !look.vault || look.unbound || look.merged || len(look.owed) != 1 || !slices.Equal(look.signerIds, leavingIds) {
		t.Fatalf("a look: %+v, %v", look, err)
	}
	if err := client.Repo(test.logId).SignMovedAgain(t.Context(), look.owed); err != nil || look.owed[0].Err != nil || test.streams.vouchCount != 1 {
		t.Fatalf("vouched %d times: %v, %v", test.streams.vouchCount, err, look.owed[0].Err)
	}
	if owed, err := client.Repo(test.logId).MovedOwed(t.Context(), leavingIds); err != nil || len(owed) != 0 {
		t.Fatalf("%d are owed still: %v", len(owed), err)
	}
}

// A vault may be merged into at any time, so a device that saw no merge stream there looks again as a device ends, and
// vouches for one its owner's phone made meanwhile. No base waits for it: readers judge its signer in the state now.
func TestAVaultIsLookedAtAgainAsADeviceEnds(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.admitAdmin("lost phone")
	repoId := net.movedRepo(net.owner, "a vault")
	net.repoAdmin(net.owner, repoId, phone.sidecarId, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	merged, lookCount, vouchCount := false, 0, 0
	signerId := phone.sidecarId
	client := &EvsClient{settings: DefaultEvsSettings(), log: NewNoopLogger()}
	client.movedAgain.look = func(ctx context.Context, lookedId Id, leavingIds []Id) (*evsMovedLook, error) {
		if lookedId != repoId {
			return &evsMovedLook{}, nil
		}
		lookCount += 1
		look := &evsMovedLook{vault: true}
		if merged {
			look.signerIds = []Id{signerId}
			if !EvsRepoAdminStands(net.log.State(), repoId, signerId) {
				look.owed = []*EvsMovedOwed{{RefId: testConfigId("a merge stream"), Version: 1, SignerId: signerId, vouch: func(ctx context.Context, auth *bridge.AuthPin) error {
					t.Error("vouched outside the signing")
					return nil
				}}}
			}
		}
		return look, nil
	}
	client.movedAgain.sign = func(ctx context.Context, signedId Id, owed []*EvsMovedOwed) error {
		vouchCount += 1
		signerId = net.owner.sidecarId
		return nil
	}
	pass := func(when string, looks int, vouches int) {
		t.Helper()
		state := net.log.State()
		if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()), true); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if _, err := client.signMovedAgainPass(t.Context(), state, net.owner.sidecarId, time.UnixMilli(state.TimeMs()).Add(time.Hour), false); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if lookCount != looks || vouchCount != vouches {
			t.Fatalf("%s: %d looks, vouched %d times", when, lookCount, vouchCount)
		}
	}
	pass("before any merge", 1, 0)
	merged = true
	pass("while nobody ended", 1, 0)
	net.revokeLost(net.owner, phone.sidecarId)
	state := net.log.State()
	for _, looked := range []bool{true, false} {
		if !looked {
			client.movedAgain.forget(repoId)
		}
		for _, own := range []bool{false, true} {
			if err := client.holdBaseMovedOwed(t.Context(), state, net.owner.sidecarId, own, time.UnixMilli(state.TimeMs())); err != nil {
				t.Errorf("a base waits for a vault's merge stream: %v", err)
			}
		}
	}
	if vouchCount != 0 {
		t.Error("the base vouched for it")
	}
	pass("once the phone is gone", lookCount+2, 1)
	pass("after the vouch", lookCount, 1)
}

// A vouch's ref name says its signer, the migration and the ingester, and is neither a merge stream's nor another's.
func TestAVouchsRefNameSaysWhatItIsFor(t *testing.T) {
	signerId, migrationId, ingesterId := evsTestId("signer"), evsTestId("migration"), evsTestId("ingester")
	refName := recordMergeVouchRefName(signerId, migrationId, ingesterId)
	if a, b, c, ok := recordMergeVouchOf(refName); !ok || a != signerId || b != migrationId || c != ingesterId {
		t.Fatalf("%s names %s, %s and %s: %t", refName, a, b, c, ok)
	}
	if _, _, ok := recordMergeStreamOf(refName); ok {
		t.Error("a vouch reads as a merge stream")
	}
	if evsExportLeftOutReason(refName, false) == "" {
		t.Error("a repo's export writes a vouch")
	}
	for _, other := range [][]byte{
		recordMergeStreamRefName(signerId, migrationId), RecordStreamRefName(signerId), refName[:len(refName)-1],
		append(bytes.Clone(refName), "/x"...), EvsMainRefName, EvsOwnedRefName(signerId, recordMergeVouchRefNameRest+migrationId.String()),
	} {
		if _, _, _, ok := recordMergeVouchOf(other); ok {
			t.Errorf("%s reads as a vouch", other)
		}
	}
}
