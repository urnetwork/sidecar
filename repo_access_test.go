//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A team with one general repo that two members have access to by name, and a Sidecar that is the repo's admin device.
type testRepoAccess struct {
	net       *testConfigNet
	sidecar   *Sidecar
	authority *testMemberRemoveAuthority
	deltaApi  *testDeltaApi
	repoId    Id
	reader    Id
	writer    Id
}

// The act authority as a config follower's, whose verified state the access is read from.
type testRepoAccessAuthority struct {
	*testMemberRemoveAuthority
}

func (self *testRepoAccessAuthority) configVerifiedState() *ConfigState {
	return self.State()
}

func newTestRepoAccess(t *testing.T) *testRepoAccess {
	t.Helper()
	net := newTestConfigNet(t)
	test := &testRepoAccess{net: net, repoId: net.createGeneralRepo("a project")}
	test.reader, _ = net.consentedMember("a reader")
	test.writer, _ = net.consentedMember("a writer")
	for member, grant := range map[Id]*protocol.RepoGrant{
		test.reader: {Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, Expires: net.log.State().TimeMs() + time.Hour.Milliseconds()},
		test.writer: {Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER},
	} {
		grant.Header, grant.RepoId, grant.Subject = net.header(), test.repoId.Bytes(), member.Bytes()
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, grant)
	}
	test.sidecar, test.authority, test.deltaApi, _ = newTestMemberRemoveSidecar(t, net)
	t.Cleanup(test.sidecar.InstallAuthority(&testRepoAccessAuthority{testMemberRemoveAuthority: test.authority}))
	// the device is the owner's: its own record says so too, since a signature names the record's id
	test.sidecar.identity.SidecarId = net.owner.sidecarId
	record, err := loadSidecarIdentity(test.sidecar.coreSecrets)
	if err != nil {
		t.Fatal(err)
	}
	record.identity.SidecarId = net.owner.sidecarId
	if err := test.sidecar.coreSecrets.Put(sidecarIdentityRecordName, record.encode()); err != nil {
		t.Fatal(err)
	}
	return test
}

// The owner takes the writer's access back, as the log has it from then on.
func (self *testRepoAccess) revokeWriter() {
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{
		Header: self.net.header(), RepoId: self.repoId.Bytes(), Subject: self.writer.Bytes(),
	})
	self.authority.setState(self.net.log.State())
}

// Access by name reads as it stands: whom it is for, what and until when, none that ran out.
func TestRepoAccessListsWhatStands(t *testing.T) {
	test := newTestRepoAccess(t)
	state := test.net.log.State()
	now := time.UnixMilli(state.TimeMs())
	access, err := state.repoAccess(test.repoId, test.net.owner.sidecarId, test.net.ownerMemberId, now)
	if err != nil {
		t.Fatal(err)
	}
	if !access.Admin || len(access.Rows) != 2 {
		t.Fatalf("admin %t, %d rows", access.Admin, len(access.Rows))
	}
	for _, row := range access.Rows {
		reads := row.Subject == test.reader && row.Role == protocol.RepoGrantRole_REPO_GRANT_ROLE_READER && row.ExpiresMillis != 0
		writes := row.Subject == test.writer && row.Role == protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER && row.ExpiresMillis == 0
		if !row.SubjectIsMember || row.MemberId != row.Subject || !reads && !writes {
			t.Errorf("row %+v", row)
		}
	}
	later, err := state.repoAccess(test.repoId, test.net.owner.sidecarId, test.net.ownerMemberId, now.Add(2*time.Hour))
	if err != nil || len(later.Rows) != 1 || later.Rows[0].Subject != test.writer {
		t.Errorf("once the reader's hour is over: %+v, %v", later, err)
	}
	if other, err := state.repoAccess(test.repoId, NewId(), Id{}, now); err != nil || other.Admin || other.Read || other.Write || len(other.Rows) != 0 {
		t.Errorf("a stranger's device: %+v, %v", other, err)
	}
	if _, err := state.repoAccess(NewId(), test.net.owner.sidecarId, test.net.ownerMemberId, now); !errors.Is(err, ErrRepoAccessUnknown) {
		t.Errorf("a repo of no such id: %v", err)
	}
}

// Another member's device reads its person's own access, and neither that others have some nor whose.
func TestRepoAccessIsThePersonsOwnElsewhere(t *testing.T) {
	test := newTestRepoAccess(t)
	state := test.net.log.State()
	now := time.UnixMilli(state.TimeMs())
	access, err := state.repoAccess(test.repoId, NewId(), test.reader, now)
	if err != nil || access.Admin || len(access.Rows) != 1 || access.Rows[0].Subject != test.reader {
		t.Fatalf("a member with access reads %+v, %v", access, err)
	}
	owner := test.net.owner.sidecarId
	if stands := state.repoAccessOf(test.repoId, test.writer, owner, now); stands == nil || stands.ExpiresMillis != 0 {
		t.Errorf("the writer's access that an approval would replace: %+v", stands)
	}
	if stands := state.repoAccessOf(test.repoId, NewId(), owner, now); stands != nil {
		t.Errorf("nobody's access: %+v", stands)
	}
	stranger, _ := test.net.consentedMember("nobody yet")
	if access, err := test.net.log.State().repoAccess(test.repoId, NewId(), stranger, now); err != nil || len(access.Rows) != 0 {
		t.Fatalf("a member without access reads %+v, %v", access, err)
	}
	test.sidecar.identity.SidecarId = NewId()
	if access, err := test.sidecar.RepoAccess(test.repoId); err != nil || access.Admin || len(access.Rows) != 0 {
		t.Fatalf("a device that is no admin reads %+v, %v", access, err)
	}
}

// Taking access back signs one RepoRevoke, of that person's alone. It works while asking and deciding are off.
func TestEndRepoAccessSignsOneRevoke(t *testing.T) {
	test := newTestRepoAccess(t)
	test.sidecar.settings.Directory.AccessRequests = false
	if test.sidecar.Directory() != nil {
		t.Fatal("a directory stands")
	}
	args := &RepoAccessEndArgs{RepoId: test.repoId, Subject: test.writer, Confirmed: true}
	seen := []byte{}
	if harnessSavesInBrowser {
		// a browser asks for the person's key too (TestEndRepoAccessInABrowserTakesThePersonsKey)
		key, keyId := addTestPresenceKey(t, test.authority.testActAuthority)
		args.Check = testPresenceCheck(t, key, keyId, &seen)
	}
	if err := test.sidecar.EndRepoAccess(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	if harnessSavesInBrowser && len(seen) == 0 {
		t.Error("a browser ends it without the person's key")
	}
	posts := test.deltaApi.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("%d statements posted", len(posts))
	}
	signed, revoke := &bridge.Signed{}, &protocol.RepoRevoke{}
	if err := proto.Unmarshal(posts[0], signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), revoke); err != nil {
		t.Fatal(err)
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_REPO_REVOKE) || Id(revoke.GetRepoId()) != test.repoId || Id(revoke.GetSubject()) != test.writer {
		t.Fatalf("signed %v", revoke)
	}
}

// Nothing is signed for a call that is no person's or that they didn't confirm, for access that nobody has, or on a
// device that is no admin of the repo.
func TestEndRepoAccessRefuses(t *testing.T) {
	test := newTestRepoAccess(t)
	args := func() *RepoAccessEndArgs {
		return &RepoAccessEndArgs{RepoId: test.repoId, Subject: test.writer, Confirmed: true}
	}
	unconfirmed := args()
	unconfirmed.Confirmed = false
	if err := test.sidecar.EndRepoAccess(t.Context(), unconfirmed); !errors.Is(err, ErrDirectoryPersonOnly) {
		t.Errorf("unconfirmed: %v", err)
	}
	if err := test.sidecar.EndRepoAccess(withSidecarProgramCaller(t.Context()), args()); !errors.Is(err, ErrDirectoryPersonOnly) {
		t.Errorf("a program's call: %v", err)
	}
	nobody := args()
	nobody.Subject = NewId()
	if err := test.sidecar.EndRepoAccess(t.Context(), nobody); !errors.Is(err, ErrRepoAccessGone) {
		t.Errorf("nobody's access: %v", err)
	}
	test.revokeWriter()
	if err := test.sidecar.EndRepoAccess(t.Context(), args()); !errors.Is(err, ErrRepoAccessGone) {
		t.Errorf("access that was taken back meanwhile: %v", err)
	}
	test.sidecar.identity.SidecarId = NewId()
	if err := test.sidecar.EndRepoAccess(t.Context(), args()); !errors.Is(err, ErrRepoAccessAdmin) {
		t.Errorf("another device: %v", err)
	}
	if posts := test.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements posted", len(posts))
	}
}

// What a config writer took back, only a config writer gives again: another admin's approval would give nothing.
func TestRepoAccessBarredUntilAConfigWriterGivesIt(t *testing.T) {
	test := newTestRepoAccess(t)
	barred := func(signerId Id) bool {
		return test.net.log.State().repoAccessBarred(test.repoId, test.writer, signerId)
	}
	if barred(NewId()) {
		t.Error("barred with nothing taken back")
	}
	test.revokeWriter()
	if !barred(NewId()) {
		t.Error("another admin's grant would lift what a config writer took back")
	}
	if barred(test.net.owner.sidecarId) {
		t.Error("the config writer cannot give it again")
	}
}
