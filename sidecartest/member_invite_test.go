//go:build !js && !ios && !android && !sdk_mobile_bind

// An invited person's first device (identity_member_invite.go), on real Sidecars whose authority is a log every reader
// verifies and whose joins the fake api carries as server does: what one yes signs, and what no proof, a wrong one, a
// refusal, an ended invite, a removal or a lost post leaves (DESIGN §7.5, §8.5; DESIGN-UI TM3).

package sidecartest

import (
	"bytes"
	"encoding/base32"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testInviteEmail = "lin@team.example"

// A network whose owner's laptop invites people.
type testInviteWorld struct {
	t         *testing.T
	world     *Fs98World
	admission *AdmissionNet
	owner     *AdmissionDevice
	laptop    *Fs98Host
	api       *FakeApi
}

func newTestInviteWorld(t *testing.T) *testInviteWorld {
	t.Helper()
	world := NewFs98World(t, newTestNet(t), &Fs98Settings{RecoveryBindings: true, StatementTimeout: time.Hour})
	t.Cleanup(world.Close)
	admission := world.Admission()
	owner := admission.Owner()
	laptop := world.AddHost("owner laptop", owner.MemberId, owner, 0)
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	return &testInviteWorld{t: t, world: world, admission: admission, owner: owner, laptop: laptop, api: api}
}

func (self *testInviteWorld) running() *sidecar.Sidecar {
	return self.laptop.Sidecar.Sidecar()
}

// A bearer as api answers one.
func testInviteBearer(label string) string {
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	return "ur-invite-" + encoding.EncodeToString(sidecar.NewId().Bytes()) + "-" + encoding.EncodeToString(bytes.Repeat([]byte(label[:1]), 32))
}

// The link of an invite the owner's laptop made for the person.
func (self *testInviteWorld) invite(role bridge.MemberRole, lasts time.Duration) string {
	self.t.Helper()
	inviter, err := self.running().Inviter()
	if err != nil {
		self.t.Fatal(err)
	}
	link, err := inviter.Link(testInviteBearer("a"))
	if err != nil {
		self.t.Fatal(err)
	}
	if err := self.running().KeepMemberInvite(link, testInviteEmail, role, self.admission.Clock().Now().Add(lasts)); err != nil {
		self.t.Fatal(err)
	}
	return link
}

func testParseInvite(t *testing.T, link string) *sidecar.MemberInvite {
	t.Helper()
	invite, err := sidecar.ParseMemberInvite(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	return invite
}

// A device enrolled in the network and not in its log, as a person's is once they accepted: anchored by the link.
func (self *testInviteWorld) enrolled(name string) *sidecar.Sidecar {
	self.t.Helper()
	testSidecar, err := self.world.net.AddSidecarIn(name, self.admission.NetworkId(), sidecar.DefaultSidecarSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	genesisChain := self.admission.GenesisChain()
	if err := testSidecar.Sidecar().TrustFirstUse(genesisChain[:]); err != nil {
		self.t.Fatal(err)
	}
	return testSidecar.Sidecar()
}

// The device's join by the link, as api then lists it for the member it accepted as.
func (self *testInviteWorld) ask(device *sidecar.Sidecar, link string, memberId sidecar.Id) *sidecar.SidecarMemberJoin {
	self.t.Helper()
	if err := device.AskToJoin(self.admission.Context(), testParseInvite(self.t, link), memberId, false); err != nil {
		self.t.Fatal(err)
	}
	return self.listed(device, memberId)
}

func (self *testInviteWorld) listed(device *sidecar.Sidecar, memberId sidecar.Id) *sidecar.SidecarMemberJoin {
	self.t.Helper()
	join := self.api.InviteJoin(device.Identity().SidecarId)
	if join == nil {
		self.t.Fatal("api holds no join of the device")
	}
	return &sidecar.SidecarMemberJoin{SidecarId: join.SidecarId, MemberId: memberId, InviteId: join.InviteId, Mac: join.Mac}
}

func (self *testInviteWorld) take(joins ...*sidecar.SidecarMemberJoin) []*sidecar.SidecarMemberJoinResult {
	self.t.Helper()
	self.world.Settle()
	results, err := self.running().TakeMemberJoins(self.admission.Context(), joins)
	if err != nil || len(results) != len(joins) {
		self.t.Fatalf("%d joins: %+v %v", len(joins), results, err)
	}
	return results
}

// The laptop's item for the device, nil for none.
func (self *testInviteWorld) item(device *sidecar.Sidecar) *sidecar.SidecarApprovalItem {
	self.t.Helper()
	return testAdmissionItem(self.laptop, device.Identity().SidecarId)
}

// The item of a device whose join the laptop just took, which offers an approval.
func (self *testInviteWorld) offered(device *sidecar.Sidecar) *sidecar.SidecarApprovalItem {
	self.t.Helper()
	item := self.item(device)
	if item == nil || item.Refusal != nil || item.Invite == nil || item.SignaturesNeeded != 1 ||
		!slices.Equal(item.Decisions, []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}) {
		self.t.Fatalf("the item: %+v", item)
	}
	return item
}

// Nothing of the device or the member is in the log, and the laptop offers no approval of it.
func (self *testInviteWorld) letsNobodyIn(name string, device *sidecar.Sidecar, memberId sidecar.Id) {
	self.t.Helper()
	if item := self.item(device); item != nil && slices.Contains(item.Decisions, sidecar.SidecarDecisionApprove) {
		self.t.Errorf("%s: offered %+v", name, item)
	}
	state := self.admission.State()
	if state.SidecarRow(device.Identity().SidecarId) != nil || state.Member(memberId) != nil {
		self.t.Errorf("%s: let in", name)
	}
}

func (self *testInviteWorld) tip() uint64 {
	self.world.Settle()
	return self.admission.Tip().GetVersion()
}

// The state's word for the device: admitted, and its member's first by §8.5's invited clause.
func (self *testInviteWorld) letIn(device *sidecar.Sidecar, memberId sidecar.Id, role bridge.MemberRole) {
	self.t.Helper()
	identity, state := device.Identity(), self.admission.State()
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	row := state.SidecarRow(identity.SidecarId)
	if state.Member(memberId).GetRole() != role || row == nil || row.GetRevokedAt() != 0 || !acl.ConsentedFor(identity.SidecarId, memberId) {
		self.t.Fatalf("the member %+v and the device %+v", state.Member(memberId), row)
	}
}

// One yes lets the person in with the role the laptop's own record holds, and the device as their first, which opens
// what is theirs. The device's number is the one it shows itself. The invite is then used up, and the same proof is
// worth nothing.
func TestOneYesLetsAPersonAndTheirDeviceIn(t *testing.T) {
	world := newTestInviteWorld(t)
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_AUDITOR, 24*time.Hour)
	invites, err := world.running().MemberInvites()
	if err != nil || len(invites) != 1 || invites[0].Email != testInviteEmail || invites[0].Role != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
		t.Fatalf("the kept invites: %+v %v", invites, err)
	}
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	join := world.ask(phone, link, memberId)
	if state, err := phone.JoinState(world.admission.Context()); err != nil || !state.Waits || state.LetIn {
		t.Fatalf("the phone's state: %+v, %v", state, err)
	}
	result := world.take(join)[0]
	item := world.offered(phone)
	number, err := phone.SafetyNumber()
	if err != nil || result.Err != nil || result.ApprovalId == nil || *result.ApprovalId != item.ApprovalId || item.SafetyNumber != number ||
		item.Invite.Email != testInviteEmail || item.Invite.AdmitRole != bridge.MemberRole_MEMBER_ROLE_AUDITOR || item.Invite.MemberStands {
		t.Fatalf("%+v %+v, want %s, %v", item, item.Invite, number, err)
	}
	if again := world.take(join)[0]; again.ApprovalId == nil || *again.ApprovalId != item.ApprovalId || world.api.RouteCount("GET /sidecar/identity/<sidecar_id>") != 1 {
		t.Errorf("taken again: %+v after %d lookups", again, world.api.RouteCount("GET /sidecar/identity/<sidecar_id>"))
	}

	before := world.tip()
	if err := world.laptop.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	if world.tip() != before+2 || world.item(phone) != nil {
		t.Errorf("%d entries, the item %+v", world.tip()-before, world.item(phone))
	}
	if invites, err := world.running().MemberInvites(); err != nil || len(invites) != 0 {
		t.Errorf("a used invite is kept: %+v %v", invites, err)
	}
	if again := world.take(join)[0]; !errors.Is(again.Err, sidecar.ErrSidecarAdmissionSettled) {
		t.Errorf("the same proof again: %+v", again)
	}
}

// A person invited as an admin joins as a member: the role is the admins' own change.
func TestAnInvitedAdminJoinsAsAMember(t *testing.T) {
	world := newTestInviteWorld(t)
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	world.take(world.ask(phone, world.invite(bridge.MemberRole_MEMBER_ROLE_ADMIN, 24*time.Hour), memberId))
	item := world.offered(phone)
	if item.Invite.Role != bridge.MemberRole_MEMBER_ROLE_ADMIN || item.Invite.AdmitRole != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Fatalf("%+v", item.Invite)
	}
	if err := world.laptop.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
}

// Whoever api lists, a device is let in by its own proof alone: not with no proof, not with another's, and not under
// another member, invite or network than the proof names. None of it reads as an error of the person's: each says only
// that this device has no proof.
func TestApiCannotNameAStrangerIn(t *testing.T) {
	world := newTestInviteWorld(t)
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	otherLink := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	phone, stranger, memberId := world.enrolled("lin phone"), world.enrolled("stranger"), sidecar.NewId()
	join := world.ask(phone, link, memberId)
	invite, other := testParseInvite(t, link), testParseInvite(t, otherLink)
	strangerId := stranger.Identity().SidecarId
	mac := func(edit func(join *sidecar.MemberInviteJoin)) []byte {
		identity := phone.Identity()
		request := &sidecar.MemberInviteJoin{NetworkId: identity.NetworkId, InviteId: invite.InviteId(), SidecarId: identity.SidecarId,
			IdentityPublicKey: identity.IdentityPublicKey, MemberId: memberId}
		edit(request)
		answer, err := invite.Fragment().JoinMac(request)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	before := world.tip()
	for _, c := range []struct {
		name string
		edit func(join *sidecar.SidecarMemberJoin)
		want error
	}{
		{name: "a stranger with no proof", edit: func(join *sidecar.SidecarMemberJoin) { join.SidecarId, join.Mac = strangerId, nil }, want: sidecar.ErrMemberInviteJoinRefused},
		{name: "a stranger with the person's", edit: func(join *sidecar.SidecarMemberJoin) { join.SidecarId = strangerId }, want: sidecar.ErrMemberInviteJoinRefused},
		{name: "the device as another member", edit: func(join *sidecar.SidecarMemberJoin) { join.MemberId = sidecar.NewId() }, want: sidecar.ErrMemberInviteJoinRefused},
		{name: "another invite", edit: func(join *sidecar.SidecarMemberJoin) { join.InviteId = other.InviteId() }, want: sidecar.ErrMemberInviteJoinRefused},
		{name: "an invite nobody here made", edit: func(join *sidecar.SidecarMemberJoin) { join.InviteId = sidecar.NewId() }, want: sidecar.ErrSidecarMemberInviteUnknown},
		{name: "a proof for another network", edit: func(join *sidecar.SidecarMemberJoin) {
			join.Mac = mac(func(request *sidecar.MemberInviteJoin) { request.NetworkId = sidecar.NewId() })
		}, want: sidecar.ErrMemberInviteJoinRefused},
		{name: "a proof of another key", edit: func(join *sidecar.SidecarMemberJoin) {
			join.Mac = mac(func(request *sidecar.MemberInviteJoin) {
				request.IdentityPublicKey = stranger.Identity().IdentityPublicKey
			})
		}, want: sidecar.ErrMemberInviteJoinRefused},
	} {
		edited := *join
		c.edit(&edited)
		if result := world.take(&edited)[0]; result.ApprovalId != nil || !errors.Is(result.Err, c.want) {
			t.Errorf("%s: %+v, want %v", c.name, result, c.want)
		}
		world.letsNobodyIn(c.name, phone, memberId)
		world.letsNobodyIn(c.name, stranger, edited.MemberId)
	}
	if world.tip() != before {
		t.Error("something was signed")
	}
	// the person's own proof still counts
	world.take(join)
	world.offered(phone)
}

// A link that reached someone else who can also sign in as the person: the item shows that device's number, which is not
// the one the person reads from theirs.
func TestAForwardedLinkShowsItsUsersNumber(t *testing.T) {
	world := newTestInviteWorld(t)
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	mine, theirs := world.enrolled("lin phone"), world.enrolled("other phone")
	world.take(world.ask(theirs, link, sidecar.NewId()))
	wanted, err := mine.SafetyNumber()
	if err != nil {
		t.Fatal(err)
	}
	if item := world.offered(theirs); item.SafetyNumber == "" || item.SafetyNumber == wanted {
		t.Fatalf("the number %q, the person's is %q", item.SafetyNumber, wanted)
	}
}

// Two devices that opened one link: the approval of one, landed or still on its way, leaves the other none.
func TestAnInviteLetsOneDeviceIn(t *testing.T) {
	world := newTestInviteWorld(t)
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	phone, tablet, memberId := world.enrolled("lin phone"), world.enrolled("lin tablet"), sidecar.NewId()
	phoneJoin, tabletJoin := world.ask(phone, link, memberId), world.ask(tablet, link, memberId)
	world.take(phoneJoin, tabletJoin)
	phoneItem := world.offered(phone)
	tabletItem := world.offered(tablet)

	if _, err := world.world.net.Faults().Add(&FaultPlan{Op: FaultOpHttp, KeyPrefix: "/network/config/delta", Result: FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if err := world.laptop.Decide(phoneItem.ApprovalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarActPending) {
		t.Fatalf("an approval on its way: %v", err)
	}
	if item := world.item(tablet); item == nil || !errors.Is(item.Refusal, sidecar.ErrSidecarMemberInviteUsed) {
		t.Fatalf("the other device meanwhile: %+v", item)
	}
	if err := world.laptop.Decide(tabletItem.ApprovalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
		t.Errorf("approved meanwhile: %v", err)
	}
	if err := world.running().PostPendingStatements(world.admission.Context()); err != nil {
		t.Fatal(err)
	}
	world.world.Settle()
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if result := world.take(phoneJoin, tabletJoin)[1]; !errors.Is(result.Err, sidecar.ErrSidecarMemberInviteUnknown) || world.item(tablet) != nil {
		t.Errorf("the other device afterwards: %+v %+v", result, world.item(tablet))
	}
}

// A refused invite and an ended one let nobody in, whatever api lists afterwards.
func TestARefusedOrEndedInviteLetsNobodyIn(t *testing.T) {
	world := newTestInviteWorld(t)
	refused, refusedId := world.enrolled("refused phone"), sidecar.NewId()
	refusedJoin := world.ask(refused, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), refusedId)
	world.take(refusedJoin)
	if err := world.laptop.Decide(world.offered(refused).ApprovalId, sidecar.SidecarDecisionDeny); err != nil {
		t.Fatal(err)
	}
	if result := world.take(refusedJoin)[0]; !errors.Is(result.Err, sidecar.ErrSidecarMemberInviteUnknown) || world.item(refused) != nil {
		t.Errorf("after the refusal: %+v %+v", result, world.item(refused))
	}
	world.letsNobodyIn("refused", refused, refusedId)

	late, lateId := world.enrolled("late phone"), sidecar.NewId()
	lateJoin := world.ask(late, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, time.Hour), lateId)
	world.take(lateJoin)
	approvalId := world.offered(late).ApprovalId
	world.admission.Clock().Advance(time.Hour)
	if item := world.item(late); item == nil || !errors.Is(item.Refusal, sidecar.ErrSidecarMemberInviteEnded) {
		t.Errorf("after the end: %+v", item)
	}
	if err := world.laptop.Decide(approvalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
		t.Errorf("approved after the end: %v", err)
	}
	if result := world.take(lateJoin)[0]; !errors.Is(result.Err, sidecar.ErrSidecarMemberInviteUnknown) {
		t.Errorf("the ended invite is kept: %+v", result)
	}
	world.letsNobodyIn("ended", late, lateId)
}

// A person api lists no more, refused elsewhere or removed, waits here no more.
func TestAJoinApiDropsIsNoItem(t *testing.T) {
	world := newTestInviteWorld(t)
	phone := world.enrolled("lin phone")
	world.take(world.ask(phone, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), sidecar.NewId()))
	world.offered(phone)
	world.take()
	if item := world.item(phone); item != nil {
		t.Fatalf("%+v", item)
	}
}

// The second of the two posts is lost. The person stands with no device, which reaches nothing, and the device's
// admission goes again with the same bytes: no second yes, and each lands once.
func TestTheDevicesHalfGoesAgain(t *testing.T) {
	world := newTestInviteWorld(t)
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	world.take(world.ask(phone, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), memberId))
	item := world.offered(phone)
	before := world.tip()
	world.loseSecondPost()
	if err := world.laptop.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarActPending) {
		t.Fatalf("the lost post: %v", err)
	}
	if state := world.admission.State(); state.Member(memberId) == nil || state.SidecarRow(phone.Identity().SidecarId) != nil || world.tip() != before+1 {
		t.Fatalf("after one post: the member %+v, %d entries", state.Member(memberId), world.tip()-before)
	}
	if err := world.running().PostPendingStatements(world.admission.Context()); err != nil {
		t.Fatal(err)
	}
	if world.tip() != before+2 {
		t.Errorf("%d entries", world.tip()-before)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
}

func (self *testInviteWorld) loseSecondPost() {
	self.t.Helper()
	if _, err := self.world.net.Faults().Add(&FaultPlan{Op: FaultOpHttp, KeyPrefix: "/network/config/delta", Nth: 2, Result: FailBeforeApply}); err != nil {
		self.t.Fatal(err)
	}
}

// Leaves a person who stands with a device that isn't let in: the device's admission was lost and its time passed.
func (self *testInviteWorld) halfLetIn(phone *sidecar.Sidecar, memberId sidecar.Id) (join *sidecar.SidecarMemberJoin, item *sidecar.SidecarApprovalItem) {
	self.t.Helper()
	join = self.ask(phone, self.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), memberId)
	self.take(join)
	self.loseSecondPost()
	if err := self.laptop.Decide(self.offered(phone).ApprovalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarActPending) {
		self.t.Fatalf("the lost post: %v", err)
	}
	self.admission.Clock().Advance(2 * time.Hour)
	if err := self.running().PostPendingStatements(self.admission.Context()); err != nil {
		self.t.Fatal(err)
	}
	self.take(join)
	item = self.offered(phone)
	if !item.Invite.MemberStands || self.admission.State().SidecarRow(phone.Identity().SidecarId) != nil {
		self.t.Fatalf("%+v", item.Invite)
	}
	return join, item
}

// The device's admission never landed: the item waits again, says the person is in already, and a second yes signs the
// device alone.
func TestASecondYesLetsTheDeviceAloneIn(t *testing.T) {
	world := newTestInviteWorld(t)
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	_, item := world.halfLetIn(phone, memberId)
	before := world.tip()
	if err := world.laptop.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	if world.tip() != before+1 {
		t.Errorf("%d entries", world.tip()-before)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
}

// The person is removed between the two halves: the device's admission is refused, no yes here brings the person back,
// and the invite is erased.
func TestARemovalBetweenTheHalvesStands(t *testing.T) {
	world := newTestInviteWorld(t)
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	join := world.ask(phone, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), memberId)
	world.take(join)
	approvalId := world.offered(phone).ApprovalId
	world.loseSecondPost()
	if err := world.laptop.Decide(approvalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarActPending) {
		t.Fatalf("the lost post: %v", err)
	}
	world.admission.MustLand(world.admission.Sign(world.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, world.admission.MemberRevoke(memberId)))
	before := world.tip()
	if err := world.running().PostPendingStatements(world.admission.Context()); err != nil {
		t.Fatal(err)
	}
	if result := world.take(join)[0]; !errors.Is(result.Err, sidecar.ErrSidecarMemberInviteUnknown) {
		t.Errorf("the removed person's join: %+v", result)
	}
	if err := world.laptop.Decide(approvalId, sidecar.SidecarDecisionApprove); err == nil {
		t.Error("approved")
	}
	world.letsNobodyIn("removed", phone, memberId)
	if world.tip() != before {
		t.Errorf("%d entries after the removal", world.tip()-before)
	}
}

// What the person was shown moves while the presence check asks them: nothing is signed, and the check was asked once.
func TestAChangeDuringTheCheckSignsNothing(t *testing.T) {
	world := newTestInviteWorld(t)
	if _, err := world.laptop.AddPresenceKey(); err != nil {
		t.Fatal(err)
	}
	admission := world.admission
	// a second Owner, whose own role the last change leaves as it is, so their signature counts for it
	adminId, admin := admission.ConsentedMember("admin")
	admission.MustLand(admission.Sign(world.owner, bridge.SignedType_SIGNED_ADMIN_SET,
		admission.AdminSet([]sidecar.Id{world.owner.MemberId, adminId}, nil, 0)))
	decide := func(phone *sidecar.Sidecar, meanwhile func()) (error, int) {
		asked := 0
		prompt := world.laptop.Daemon.PresencePrompt(world.running())
		err := world.running().DecideApproval(admission.Context(), world.offered(phone).ApprovalId, sidecar.SidecarDecisionApprove, sidecar.SidecarActConfirmed,
			func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
				asked += 1
				meanwhile()
				world.world.Settle()
				return prompt(countersignedBytes)
			})
		return err, asked
	}

	// another admin lets the person in with another role
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	world.take(world.ask(phone, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), memberId))
	err, asked := decide(phone, func() {
		admission.MustLand(admission.Sign(admin, bridge.SignedType_SIGNED_MEMBER_ADMIT, admission.MemberAdmit(memberId, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN)))
	})
	if !errors.Is(err, sidecar.ErrSidecarApprovalChanged) || asked != 1 || admission.State().SidecarRow(phone.Identity().SidecarId) != nil {
		t.Errorf("let in elsewhere: %v after %d checks", err, asked)
	}

	// the person is removed
	tablet, tabletMemberId := world.enrolled("other phone"), sidecar.NewId()
	world.halfLetIn(tablet, tabletMemberId)
	err, asked = decide(tablet, func() {
		admission.MustLand(admission.Sign(admin, bridge.SignedType_SIGNED_MEMBER_REVOKE, admission.MemberRevoke(tabletMemberId)))
	})
	if err == nil || asked != 1 {
		t.Errorf("removed: %v after %d checks", err, asked)
	}
	world.letsNobodyIn("removed", tablet, tabletMemberId)

	// the inviter is an admin no more
	late, lateId := world.enrolled("late phone"), sidecar.NewId()
	world.take(world.ask(late, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), lateId))
	err, asked = decide(late, func() {
		admission.MustLand(admission.Sign(admin, bridge.SignedType_SIGNED_ADMIN_SET, admission.AdminSet([]sidecar.Id{adminId}, nil, 0)))
	})
	if !errors.Is(err, sidecar.ErrSidecarApprovalAuthority) || asked != 1 {
		t.Errorf("demoted: %v after %d checks", err, asked)
	}
	world.letsNobodyIn("demoted", late, lateId)
}

// A person made an admin before their first device is let in: other signers would have to count, who hold no proof, so
// the item says what to do.
func TestAnAdminWithNoDeviceIsNotLetInByAnInvite(t *testing.T) {
	world := newTestInviteWorld(t)
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	_, item := world.halfLetIn(phone, memberId)
	world.admission.MustLand(world.admission.Sign(world.owner, bridge.SignedType_SIGNED_ADMIN_SET,
		world.admission.AdminSet([]sidecar.Id{world.owner.MemberId}, []sidecar.Id{memberId}, 0)))
	world.world.Settle()
	if shown := world.item(phone); shown == nil || !errors.Is(shown.Refusal, sidecar.ErrSidecarMemberInviteRole) {
		t.Fatalf("%+v", shown)
	}
	if err := world.laptop.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); !errors.Is(err, sidecar.ErrSidecarApprovalNotEligible) {
		t.Fatal(err)
	}
}

// Whose device may invite is the state's word: an Owner's or an Admin's, and nothing is kept for any other.
func TestOnlyOwnersAndAdminsInvite(t *testing.T) {
	world := newTestInviteWorld(t)
	admission := world.admission
	hosts := map[string]*Fs98Host{}
	ids := map[string]sidecar.Id{}
	for _, name := range []string{"admin", "network admin", "it admin", "member"} {
		ids[name] = admission.AdmitMember(world.owner, name, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		hosts[name] = world.world.AddHost(name+" laptop", ids[name], world.owner, testInvited)
	}
	admission.MustLand(admission.Sign(world.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: admission.Header(), Owners: [][]byte{world.owner.MemberId.Bytes()}, Admins: [][]byte{ids["admin"].Bytes()},
		NetworkAdmins: [][]byte{ids["network admin"].Bytes()}, ItAdmins: [][]byte{ids["it admin"].Bytes()}}))
	world.world.Settle()
	ownerLink := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, time.Hour)
	for name, host := range hosts {
		running := host.Sidecar.Sidecar()
		keep := func(link string) error {
			return running.KeepMemberInvite(link, testInviteEmail, bridge.MemberRole_MEMBER_ROLE_MEMBER, admission.Clock().Now().Add(time.Hour))
		}
		inviter, err := running.Inviter()
		if name == "admin" {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			link, err := inviter.Link(testInviteBearer("b"))
			if err != nil || keep(link) != nil {
				t.Errorf("%s keeps no invite: %v", name, err)
			}
			// a link of another device's, whose person's proof would be that device's to check
			if err := keep(ownerLink); !errors.Is(err, sidecar.ErrSidecarMemberInviteUnknown) {
				t.Errorf("%s keeps the owner's: %v", name, err)
			}
			continue
		}
		keepErr := keep(ownerLink)
		if invites, listErr := running.MemberInvites(); !errors.Is(err, sidecar.ErrSidecarApprovalAuthority) || inviter != nil ||
			!errors.Is(keepErr, sidecar.ErrSidecarApprovalAuthority) || listErr != nil || len(invites) != 0 {
			t.Errorf("%s: %v %v, kept %+v %v", name, err, keepErr, invites, listErr)
		}
	}
}

// A device asks with its whole link alone, never as an ephemeral one, and only in the network the link names.
func TestADeviceAsksInTheLinksNetworkAlone(t *testing.T) {
	world := newTestInviteWorld(t)
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	phone := world.enrolled("lin phone")
	bearer, _, _ := strings.Cut(link, "#")
	other := testParseInvite(t, link)
	other.Fragment().GenesisSha256[0] ^= 1
	for _, c := range []struct {
		name      string
		invite    *sidecar.MemberInvite
		ephemeral bool
		want      error
	}{
		{name: "nothing", want: sidecar.ErrMemberInviteMalformed},
		{name: "a bearer alone", invite: testParseInvite(t, bearer), want: sidecar.ErrMemberInviteMalformed},
		{name: "another network's link", invite: other, want: sidecar.ErrSidecarAnchorMismatch},
		{name: "an ephemeral device", invite: testParseInvite(t, link), ephemeral: true, want: sidecar.ErrMemberInviteJoinEphemeral},
	} {
		if err := phone.AskToJoin(world.admission.Context(), c.invite, sidecar.NewId(), c.ephemeral); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.invite != nil && c.invite.Fragment() != nil && !bytes.Equal(c.invite.Fragment().JoinSecret, make([]byte, 32)) {
			t.Errorf("%s: the join secret is still there", c.name)
		}
	}
	if state, err := phone.JoinState(world.admission.Context()); err != nil || state.Waits || world.api.InviteJoin(phone.Identity().SidecarId) != nil {
		t.Errorf("the phone: %+v, %v", state, err)
	}

	// a lost post goes again
	if _, err := world.world.net.Faults().Add(&FaultPlan{Op: FaultOpHttp, KeyPrefix: "/network/member-invite-join", Result: FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	memberId := sidecar.NewId()
	if err := phone.AskToJoin(world.admission.Context(), testParseInvite(t, link), memberId, false); err == nil {
		t.Error("the lost post answered")
	}
	posts := func() int { return world.api.RouteCount(fakeApiInviteJoinRoute) }
	// the posts of the time that passes and the looks after it, the generation's own among them
	looks := func(passes time.Duration) int {
		before := posts()
		world.admission.Clock().Advance(passes)
		for range 3 {
			if state, err := phone.JoinState(world.admission.Context()); err != nil || !state.Waits {
				t.Fatalf("the phone: %+v, %v", state, err)
			}
		}
		return posts() - before
	}
	// however often the page looks, api is asked rarely: it takes 20 posts a day of a person
	if count := looks(0); count != 0 {
		t.Errorf("%d posts right after the lost one", count)
	}
	settings := sidecar.DefaultSidecarSettings()
	if count := looks(settings.MemberJoinRetryInterval); count != 1 {
		t.Errorf("%d posts a while after the lost one", count)
	}
	if count := looks(settings.MemberJoinRetryInterval); count != 0 {
		t.Errorf("%d posts a while after one that api took", count)
	}
	world.take(world.listed(phone, memberId))
	world.offered(phone)
	if count := looks(settings.MemberJoinInterval); count != 1 {
		t.Errorf("%d posts long after one that api took", count)
	}
}

// While nobody looks, a device whose join api does not take, as for a person who waits for a paid seat, sends it again
// by itself, each time after twice the wait, and rarely once api took it.
func TestAWaitingDeviceSendsItsJoinAgainUnasked(t *testing.T) {
	world := newTestInviteWorld(t)
	phone := world.enrolled("lin phone")
	const missedCount = 3
	if _, err := world.world.net.Faults().Add(&FaultPlan{
		Op: FaultOpHttp, KeyPrefix: "/network/member-invite-join", Result: FailBeforeApply, Repeat: missedCount - 1,
	}); err != nil {
		t.Fatal(err)
	}
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	if err := phone.AskToJoin(world.admission.Context(), testParseInvite(t, link), sidecar.NewId(), false); err == nil {
		t.Fatal("the lost post answered")
	}
	clock, settings := world.admission.Clock(), sidecar.DefaultSidecarSettings()
	// waits until the phone means to send again wait after its last post, and lets that time pass
	pass := func(wait time.Duration) {
		t.Helper()
		due := time.UnixMilli(clock.Now().UnixMilli()).Add(wait)
		if err := clock.AwaitDeadline(world.admission.Context(), due); err != nil {
			t.Fatalf("no post is due after %s: %v", wait, err)
		}
		clock.AdvanceTo(due)
	}
	wait := settings.MemberJoinRetryInterval
	for range missedCount {
		if world.api.InviteJoin(phone.Identity().SidecarId) != nil {
			t.Fatalf("api took the join %s before it was due", wait)
		}
		pass(wait)
		wait *= 2
	}
	// the next one is due long after the one api took, so that one has come
	pass(settings.MemberJoinInterval)
	if world.api.InviteJoin(phone.Identity().SidecarId) == nil {
		t.Error("the join never came")
	}
}

// Two devices opened one link and both are approved at once: whichever binds the invite first is let in, and the other's
// failure doesn't let go of that binding.
func TestTwoApprovalsAtOnceLetOneDeviceIn(t *testing.T) {
	world := newTestInviteWorld(t)
	if _, err := world.laptop.AddPresenceKey(); err != nil {
		t.Fatal(err)
	}
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	phone, tablet, memberId := world.enrolled("lin phone"), world.enrolled("lin tablet"), sidecar.NewId()
	world.take(world.ask(phone, link, memberId), world.ask(tablet, link, memberId))
	phoneId, tabletId := world.offered(phone).ApprovalId, world.offered(tablet).ApprovalId
	prompt := world.laptop.Daemon.PresencePrompt(world.running())
	var tabletErr error
	err := world.running().DecideApproval(world.admission.Context(), phoneId, sidecar.SidecarDecisionApprove, sidecar.SidecarActConfirmed,
		func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
			// the tablet's approval comes while the phone's waits for the person
			tabletErr = world.laptop.Decide(tabletId, sidecar.SidecarDecisionApprove)
			return prompt(countersignedBytes)
		})
	if err != nil || tabletErr == nil {
		t.Fatalf("the phone: %v, the tablet: %v", err, tabletErr)
	}
	world.world.Settle()
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if world.admission.State().SidecarRow(tablet.Identity().SidecarId) != nil {
		t.Error("the tablet was let in too")
	}
}

// A person refuses a device they don't know: it leaves the list, nothing is signed, and the invite and its person stand,
// so another device by the same link is asked about. One that was let in is never refused, and api isn't asked.
func TestAPersonRefusesADeviceThatWaits(t *testing.T) {
	world := newTestInviteWorld(t)
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	stranger, memberId := world.enrolled("a stranger's phone"), sidecar.NewId()
	world.take(world.ask(stranger, link, memberId))
	world.offered(stranger)
	strangerId, before := stranger.Identity().SidecarId, world.tip()
	refuse := func(sidecarId sidecar.Id, origin sidecar.SidecarActOrigin) error {
		return world.running().RefuseWaitingDevice(world.admission.Context(), sidecarId, origin)
	}
	refusals := func() int { return world.api.RouteCount(FakeApiWaitingRefuseRoute) }

	if err := refuse(strangerId, sidecar.SidecarActUnconfirmed); !errors.Is(err, sidecar.ErrSidecarActMode) || refusals() != 0 {
		t.Errorf("with no person: %v after %d", err, refusals())
	}
	world.api.RefuseWaitingWith(sidecar.SidecarRefuseForbidden)
	var refusal *sidecar.SidecarRefuseError
	if err := refuse(strangerId, sidecar.SidecarActConfirmed); !errors.As(err, &refusal) || refusal.Code != sidecar.SidecarRefuseForbidden {
		t.Errorf("another's to refuse: %v", err)
	}
	world.offered(stranger)
	world.api.RefuseWaitingWith("")
	if err := refuse(strangerId, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if item := world.item(stranger); item != nil || world.api.InviteJoin(strangerId) != nil || world.tip() != before {
		t.Errorf("after it: %+v, %d entries", item, world.tip()-before)
	}
	world.letsNobodyIn("a refused device", stranger, memberId)
	if err := refuse(strangerId, sidecar.SidecarActConfirmed); !errors.As(err, &refusal) || refusal.Code != sidecar.SidecarRefuseGone {
		t.Errorf("again: %v", err)
	}

	phone := world.enrolled("lin phone")
	world.take(world.ask(phone, link, memberId))
	if err := world.laptop.Decide(world.offered(phone).ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	count := refusals()
	if err := refuse(phone.Identity().SidecarId, sidecar.SidecarActConfirmed); !errors.As(err, &refusal) || refusal.Code != sidecar.SidecarRefuseSettled || refusals() != count {
		t.Errorf("a device that is in: %v after %d", err, refusals()-count)
	}
}
