// An Owner's own recovery (config_recovery_owner.go) on the test network with team_roles on: who can't keep an Owner out,
// who can stop a thief with their code, and what becomes of a recovery that doesn't go in by the code alone.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testConfigDayMs = 24 * testConfigHourMs

// A Team of an Owner and two Admins, where two signatures count, with team_roles on and the Owner's recovery code made.
type testOwnerRecovery struct {
	*testConfigTeam
	key testConfigRecoveryKey
	// the first entry of making the code, and when it was made
	codeN      uint64
	codeTimeMs int64
}

func newTestOwnerRecovery(t testing.TB) *testOwnerRecovery {
	team := newTestConfigTeam(t)
	team.turnTeamRolesOn()
	return newTestOwnerRecoveryOf(team)
}

func newTestOwnerRecoveryOf(team *testConfigTeam) *testOwnerRecovery {
	self := &testOwnerRecovery{testConfigTeam: team, key: testConfigRecovery(team.ownerMemberId, "owner"), codeN: team.n + 1}
	self.signed(bridge.SignedType_SIGNED_RECOVERY_BIND, team.recoveryBind(self.key), team.owner, team.adminB)
	self.codeTimeMs = team.log.State().CurrentBinding(team.ownerMemberId).GetTimeMs()
	return self
}

// Has two devices sign body, which completes it.
func (self *testOwnerRecovery) signed(signedType bridge.SignedType, body proto.Message, first testConfigDevice, second testConfigDevice) {
	self.t.Helper()
	proposed, proposalId := self.propose(first, signedType, body)
	if !proposed.Accepted() {
		self.t.Fatalf("%s: %v", signedType, proposed.Refusal)
	}
	if verdict := self.cosign(second, proposalId); !verdict.Completed() {
		self.t.Fatalf("%s: %v", signedType, verdict.Refusal)
	}
}

// Has two devices sign body, which takes effect nowhere: it is refused, or stays open for want of an Owner.
func (self *testOwnerRecovery) signedInVain(signedType bridge.SignedType, body proto.Message, first testConfigDevice, second testConfigDevice) {
	self.t.Helper()
	proposed, proposalId := self.propose(first, signedType, body)
	if proposed.Completed() {
		self.t.Fatalf("one signature completed %s", signedType)
	}
	if proposed.Accepted() && self.cosign(second, proposalId).Completed() {
		self.t.Fatalf("two admins completed %s", signedType)
	}
}

// Begins the recovery of device by a code.
func (self *testOwnerRecovery) begin(key testConfigRecoveryKey, device testConfigDevice) []byte {
	self.t.Helper()
	verdict := self.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, self.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.admission(device, nil, false, 0, 0)))
	if !verdict.Accepted() {
		self.t.Fatalf("beginning a recovery: %v", verdict.Refusal)
	}
	return verdict.StatementId[:]
}

// Begins the Owner's recovery at an entry of atMs.
func (self *testOwnerRecovery) beginAt(atMs int64, device testConfigDevice) []byte {
	self.t.Helper()
	// an entry comes a second after the clock
	self.wait(atMs - 1000 - self.timeMs)
	proposalId := self.begin(self.key, device)
	if window, ok := self.log.State().RecoveryWindow(proposalId); !ok || window.Row.GetWindowTimeMs() != atMs {
		self.t.Fatalf("a recovery that began at %+v, not %d", window, atMs)
	}
	return proposalId
}

func (self *testOwnerRecovery) ownerDevice(label string) testConfigDevice {
	return self.device(label, self.ownerMemberId)
}

// A device that the Owner's code let in, alone.
func (self *testOwnerRecovery) letIn(label string) testConfigDevice {
	self.t.Helper()
	device := self.ownerDevice(label)
	proposalId := self.begin(self.key, device)
	self.wait(3 * testConfigDayMs)
	self.goesIn(label, proposalId, device)
	return device
}

// Has the Owner's device and an Admin's change the code.
func (self *testOwnerRecovery) changeCode(by testConfigDevice, label string) testConfigRecoveryKey {
	self.t.Helper()
	next := testConfigRecovery(self.ownerMemberId, label)
	self.signed(bridge.SignedType_SIGNED_RECOVERY_REBIND, &protocol.RecoveryRebind{
		Header: self.header(), MemberId: self.ownerMemberId.Bytes(), PrevSha256: self.log.State().Member(self.ownerMemberId).GetRecoveryKeySha256(),
		SigningKeySha256: next.sha256(), Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE,
	}, by, self.adminB)
	return next
}

// An AdminSet with adminB as an Owner, beside the first Owner or in their place.
func (self *testOwnerRecovery) ownersSet(first bridge.MemberRole) *protocol.AdminSet {
	set := &protocol.AdminSet{Header: self.header(), Owners: [][]byte{self.adminB.memberId.Bytes()}, Admins: [][]byte{self.adminC.memberId.Bytes()}}
	if first == bridge.MemberRole_MEMBER_ROLE_OWNER {
		set.Owners = append(set.Owners, self.ownerMemberId.Bytes())
	} else {
		set.Admins = append(set.Admins, self.ownerMemberId.Bytes())
	}
	return set
}

// Makes the first Admin an Owner too.
func (self *testOwnerRecovery) secondOwner() {
	self.t.Helper()
	self.signed(bridge.SignedType_SIGNED_ADMIN_SET, self.ownersSet(bridge.MemberRole_MEMBER_ROLE_OWNER), self.owner, self.adminC)
}

func (self *testOwnerRecovery) goesIn(what string, proposalId []byte, device testConfigDevice) {
	self.t.Helper()
	if verdict := self.activate(proposalId); !verdict.Accepted() || self.log.State().SidecarRow(device.sidecarId).GetAdmittedAt() == 0 {
		self.t.Errorf("%s doesn't go in: %v", what, verdict.Refusal)
	}
	self.everyReaderAgrees()
}

func (self *testOwnerRecovery) staysOut(what string, proposalId []byte, device testConfigDevice, want error) {
	self.t.Helper()
	if verdict := self.activate(proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, want) || self.log.State().SidecarRow(device.sidecarId) != nil {
		self.t.Errorf("%s: got %v, want %v", what, verdict.Refusal, want)
	}
	self.everyReaderAgrees()
}

// Checks what the pages say of a recovery that waits, and that the log would take its activation just when they say so.
func (self *testOwnerRecovery) says(what string, proposalId []byte, stopBy string, alone bool, needsSignature bool) {
	self.t.Helper()
	state := self.log.State()
	rule := state.RecoveryRule(proposalId)
	if rule.StopBy != stopBy || rule.Alone != alone || rule.NeedsSignature != needsSignature {
		self.t.Errorf("%s: %+v, want %s, alone %t, needs a signature %t", what, rule, stopBy, alone, needsSignature)
	}
	endMs := rule.WindowTimeMs + DefaultConfigRecoverySettings().Window.Milliseconds()
	if err := self.log.CheckTick(&bridge.ApiTick{ActivatedProposalIds: [][]byte{proposalId}}, max(endMs, self.timeMs+1000)); (err != nil) != needsSignature {
		self.t.Errorf("%s: the activation at the end: %v", what, err)
	}
	asked := false
	for _, waiting := range state.AdmissionProposals() {
		asked = asked || bytes.Equal(waiting.ProposalId, proposalId)
	}
	if asked != needsSignature {
		self.t.Errorf("%s: asked of the admins %t, want %t", what, asked, needsSignature)
	}
}

// Checks that a recovery which lost "alone" stays without it to its end, and that the same device begins again and goes in.
func (self *testOwnerRecovery) staysSigned(what string, proposalId []byte, device testConfigDevice) {
	self.t.Helper()
	self.says(what, proposalId, SidecarStopByOwner, false, true)
	self.foldAll()
	self.says(what+", folded", proposalId, SidecarStopByOwner, false, true)
	self.wait(3 * testConfigDayMs)
	self.staysOut(what, proposalId, device, ErrConfigAuthority)
	self.says(what+", at its end", proposalId, SidecarStopByOwner, false, true)
	if againMs := self.log.State().RecoveryRule(proposalId).AgainMs; againMs == 0 || self.timeMs < againMs {
		self.t.Errorf("%s: begun again from %d, at %d", what, againMs, self.timeMs)
	}
	again := self.begin(self.key, device)
	self.says(what+", begun again", again, SidecarStopByOwner, true, false)
	self.says(what+", after another began", proposalId, SidecarStopByOwner, false, true)
	self.wait(3 * testConfigDayMs)
	self.goesIn(what+", begun again", again, device)
}

func (self *testOwnerRecovery) veto(proposalId []byte) *protocol.RecoveryVeto {
	return &protocol.RecoveryVeto{Header: self.header(), ProposalId: proposalId}
}

func (self *testOwnerRecovery) suspension(subjectId Id, label string) *bridge.Suspend {
	return &bridge.Suspend{Header: self.header(), Subject: subjectId.Bytes(), SuspendId: aclTestSuspendId(label)}
}

func (self *testOwnerRecovery) suspensionsEnd(subjectId Id, label string) *bridge.Unsuspend {
	return &bridge.Unsuspend{Header: self.header(), Subject: subjectId.Bytes(), SuspendId: aclTestSuspendId(label)}
}

// A base by an Admin, which folds everything so far.
func (self *testOwnerRecovery) foldAll() {
	self.t.Helper()
	if verdict := self.fold(self.adminB, self.n, self.log.State().Base().GetConfigVersion()); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
	self.everyReaderAgrees()
}

// An Owner who lost every device comes back by the code alone, 72 h after they began, though two signatures count. An
// Admin's own recovery still takes a second one.
func TestAnOwnersCodeAloneLetsThemBackIn(t *testing.T) {
	world := newTestOwnerRecovery(t)
	phone := world.ownerDevice("owner phone")
	proposalId := world.begin(world.key, phone)
	world.says("an Owner's", proposalId, SidecarStopByOwner, true, false)
	world.wait(3*testConfigDayMs - testConfigHourMs)
	world.staysOut("an hour early", proposalId, phone, ErrConfigRule)
	world.wait(testConfigHourMs)
	world.goesIn("the Owner's phone", proposalId, phone)

	keyB := testConfigRecovery(world.adminB.memberId, "b")
	world.signed(bridge.SignedType_SIGNED_RECOVERY_BIND, world.recoveryBind(keyB), world.adminB, world.adminC)
	bPhone := world.device("b phone", world.adminB.memberId)
	proposalId = world.begin(keyB, bPhone)
	world.says("an Admin's", proposalId, SidecarStopByAdmin, false, true)
	if againMs := world.log.State().RecoveryRule(proposalId).AgainMs; againMs != 0 {
		t.Errorf("an Admin who begins again needs a signature too: %d", againMs)
	}
	world.wait(3 * testConfigDayMs)
	world.staysOut("an Admin's code alone", proposalId, bPhone, ErrConfigAuthority)
	if verdict := world.cosign(world.adminC, proposalId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.says("an Admin's that another signed", proposalId, SidecarStopByAdmin, false, false)
	world.goesIn("the Admin's phone", proposalId, bPhone)
}

// Whatever two Admins do in the 72 h, the Owner's device goes in at their end by the code alone.
func TestNoAdminKeepsAnOwnerOut(t *testing.T) {
	for _, test := range []struct {
		what string
		do   func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice)
	}{
		{what: "a veto", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			world.mustRefuse(world.adminB, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId), ErrConfigNeedsOwner)
		}},
		{what: "a set of admins that changes nobody", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			world.signed(bridge.SignedType_SIGNED_ADMIN_SET, world.adminSet(2), world.adminB, world.adminC)
		}},
		{what: "a set of admins that asks for three signatures", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			world.signed(bridge.SignedType_SIGNED_ADMIN_SET, world.adminSet(3), world.adminB, world.adminC)
		}},
		{what: "a compromise of the Owner's lost device", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(world.owner, world.codeN), world.adminB, world.adminC)
		}},
		{what: "the Owner's removal", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			world.signedInVain(bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: world.header(), MemberId: world.ownerMemberId.Bytes()}, world.adminB, world.adminC)
		}},
		{what: "a suspension of the Owner as a person", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			world.mustRefuse(world.adminB, bridge.SignedType_SIGNED_SUSPEND, world.suspension(world.ownerMemberId, "person"), ErrConfigNeedsOwner)
			world.signedInVain(bridge.SignedType_SIGNED_SUSPEND, world.suspension(world.ownerMemberId, "person by two"), world.adminB, world.adminC)
		}},
		{what: "a suspension of the device that waits", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			world.mustRefuse(world.adminB, bridge.SignedType_SIGNED_SUSPEND, world.suspension(phone.sidecarId, "waiting"), ErrConfigNeedsOwner)
			world.signedInVain(bridge.SignedType_SIGNED_SUSPEND, world.suspension(phone.sidecarId, "waiting by two"), world.adminB, world.adminC)
		}},
		{what: "their own admission of the id that waits", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			taken := phone
			taken.memberId = world.adminB.memberId
			world.signedInVain(bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(taken, nil, false, 0, 0), world.adminB, world.adminC)
		}},
		{what: "a cosign by an Admin's code, which would begin the 72 h again", do: func(world *testOwnerRecovery, proposalId []byte, phone testConfigDevice) {
			keyB := testConfigRecovery(world.adminB.memberId, "b")
			world.signed(bridge.SignedType_SIGNED_RECOVERY_BIND, world.recoveryBind(keyB), world.adminB, world.adminC)
			cosigned := world.postByRecovery(keyB, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{Header: world.header(), ProposalId: proposalId})
			if cosigned.Accepted() || !errors.Is(cosigned.Refusal, ErrConfigAuthority) {
				world.t.Errorf("a cosign by a code: %v", cosigned.Refusal)
			}
		}},
	} {
		t.Run(test.what, func(t *testing.T) {
			world := newTestOwnerRecovery(t)
			// past the days in which a report contests the code
			world.wait(15 * testConfigDayMs)
			phone := world.ownerDevice("owner phone")
			proposalId := world.begin(world.key, phone)
			test.do(world, proposalId, phone)
			world.says("after it", proposalId, SidecarStopByOwner, true, false)
			world.foldAll()
			world.wait(3 * testConfigDayMs)
			world.goesIn("the Owner's phone", proposalId, phone)
		})
	}
}

// Two Admins can't take out the device that an Owner's code let in, nor suspend it, nor park it by a report on the device
// where the code was made. With an Owner's signature it goes.
func TestOnlyAnOwnerTakesOutARecoveredDevice(t *testing.T) {
	world := newTestOwnerRecovery(t)
	phone := world.letIn("owner phone")
	lost := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
	world.signedInVain(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.revocation(phone, lost), world.adminB, world.adminC)
	world.signedInVain(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(phone, world.n), world.adminB, world.adminC)
	world.signedInVain(bridge.SignedType_SIGNED_SUSPEND, world.suspension(phone.sidecarId, "by admins"), world.adminB, world.adminC)
	world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(world.owner, world.codeN), world.adminB, world.adminC)
	state := world.log.State()
	if row := state.SidecarRow(phone.sidecarId); row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 || state.Suspended(phone.sidecarId) {
		t.Errorf("the admins took out the Owner's phone: %v", row)
	}
	world.everyReaderAgrees()

	world = newTestOwnerRecovery(t)
	thief := world.letIn("thief's device")
	world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.revocation(thief, lost), world.owner, world.adminB)
	if world.log.State().SidecarRow(thief.sidecarId).GetRevokedAt() == 0 {
		t.Error("an Owner's device and an Admin's don't take out a thief's")
	}
	world.everyReaderAgrees()
}

// A thief with the code is stopped by a device of the Owner's own that they agreed to, and by another Owner. A device
// that the admins let in under the Owner's name, which the Owner never agreed to, stops nothing.
func TestWhoStopsAnOwnersRecovery(t *testing.T) {
	world := newTestOwnerRecovery(t)
	planted := world.ownerDevice("let in by the admins")
	world.signed(bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(planted, nil, false, 0, 0), world.adminB, world.adminC)

	thief := world.ownerDevice("thief's device")
	proposalId := world.begin(world.key, thief)
	world.mustRefuse(planted, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId), ErrConfigNeedsOwner)
	world.mustPost(world.owner, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
	world.wait(3 * testConfigDayMs)
	world.staysOut("stopped by the Owner's own device", proposalId, thief, ErrConfigRule)

	world.secondOwner()
	proposalId = world.begin(world.key, thief)
	world.mustRefuse(world.adminC, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId), ErrConfigNeedsOwner)
	world.mustPost(world.adminB, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
	world.wait(3 * testConfigDayMs)
	world.staysOut("stopped by another Owner", proposalId, thief, ErrConfigRule)
}

// A thief got a device in by the code. It can't stop the Owner's recovery by the same code, not in its 71st hour either:
// the recovery then waits for an admin's signature, and with it the Owner is in and takes the thief's device out.
func TestADeviceOfTheSameCodeOnlyTakesAloneAway(t *testing.T) {
	for _, folds := range []bool{false, true} {
		world := newTestOwnerRecovery(t)
		thief := world.letIn("thief's device")
		phone := world.ownerDevice("owner phone")
		proposalId := world.begin(world.key, phone)
		world.wait(3*testConfigDayMs - testConfigHourMs)
		world.says("before the contest", proposalId, SidecarStopByOwner, true, false)
		foldPoint := world.n
		world.mustPost(thief, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
		if folds {
			// one base with the contest in its tail, and one that folds it
			if verdict := world.fold(world.adminB, foldPoint, world.log.State().Base().GetConfigVersion()); !verdict.Accepted() {
				t.Fatal(verdict.Refusal)
			}
			world.everyReaderAgrees()
			world.foldAll()
		}
		world.says("contested", proposalId, SidecarStopByOwner, false, true)
		world.mustRefuse(thief, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId), ErrConfigRule)
		world.wait(testConfigHourMs)
		world.staysOut("contested, unsigned", proposalId, phone, ErrConfigAuthority)
		// the thief's device signs as the same person
		if verdict := world.cosign(thief, proposalId); verdict.Accepted() {
			t.Error("the thief's device signed beside the code")
		}
		if verdict := world.cosign(world.adminB, proposalId); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		world.says("signed", proposalId, SidecarStopByOwner, false, false)
		world.goesIn("the Owner's phone", proposalId, phone)
		world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.revocation(thief, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED), phone, world.adminB)
		if world.log.State().SidecarRow(thief.sidecarId).GetRevokedAt() == 0 {
			t.Error("the thief's device stays")
		}
		world.everyReaderAgrees()
	}
}

// Changing a stolen code doesn't give the device that it let in the veto over the new one. An Owner who came back by a
// code and made the next one on that device has the whole veto there, and the old code begins nothing any more.
func TestWhoStopsTheNextCodesRecovery(t *testing.T) {
	world := newTestOwnerRecovery(t)
	thief := world.letIn("thief's device")
	next := world.changeCode(world.owner, "owner next")
	phone := world.ownerDevice("owner phone")
	proposalId := world.begin(next, phone)
	world.mustPost(thief, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
	world.says("contested by the old code's device", proposalId, SidecarStopByOwner, false, true)
	world.mustRefuse(thief, bridge.SignedType_SIGNED_SUSPEND, world.suspension(phone.sidecarId, "waiting"), ErrConfigAuthority)
	if verdict := world.cosign(world.adminC, proposalId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.wait(3 * testConfigDayMs)
	world.goesIn("the Owner's phone", proposalId, phone)

	world = newTestOwnerRecovery(t)
	phone = world.letIn("owner phone")
	next = world.changeCode(phone, "owner next")
	thief = world.ownerDevice("thief's device")
	old := world.postByRecovery(world.key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, world.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(thief, nil, false, 0, 0)))
	if old.Accepted() || !errors.Is(old.Refusal, ErrConfigSigner) {
		t.Errorf("the old code: %v", old.Refusal)
	}
	proposalId = world.begin(next, thief)
	world.mustPost(phone, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
	world.wait(3 * testConfigDayMs)
	world.staysOut("the new code, stopped where it was made", proposalId, thief, ErrConfigRule)
}

// An Admin's report of a compromise takes "alone" from an Owner's code that was less than 14 days old, and from no older
// one, for a recovery that waits as for the next. Either way the code stays, and an Admin's signature lets the Owner in.
func TestAnAdminsReportContestsOnlyAFreshCode(t *testing.T) {
	for _, test := range []struct {
		afterMs   int64
		contested bool
	}{
		{afterMs: testConfigDayMs, contested: true},
		{afterMs: 14*testConfigDayMs - 1, contested: true},
		{afterMs: 14 * testConfigDayMs, contested: false},
	} {
		what := fmt.Sprintf("a report %d ms after the code was made", test.afterMs)
		for _, waits := range []bool{false, true} {
			world := newTestOwnerRecovery(t)
			phone := world.ownerDevice("owner phone")
			// the report completes with the cosign, two entries on
			reportMs := world.codeTimeMs + test.afterMs
			var proposalId []byte
			if waits {
				proposalId = world.beginAt(reportMs-testConfigHourMs, phone)
			}
			world.wait(reportMs - 2000 - world.timeMs)
			world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(world.owner, world.codeN), world.adminB, world.adminC)
			if binding := world.log.State().CurrentBinding(world.ownerMemberId); binding == nil || (binding.GetContestedAt() != 0) != test.contested {
				t.Fatalf("%s: the binding %v", what, binding)
			}
			if !waits {
				proposalId = world.begin(world.key, phone)
			}
			world.says(what, proposalId, SidecarStopByOwner, !test.contested, test.contested)
			if test.contested {
				if verdict := world.cosign(world.adminB, proposalId); !verdict.Accepted() {
					t.Fatal(verdict.Refusal)
				}
			}
			world.wait(3 * testConfigDayMs)
			world.goesIn(what, proposalId, phone)
		}
	}
}

// A recovery by a contested code that began on day 26 stays out on day 29, and an admin can still sign it. One begun from
// day 28 on goes in alone after its own 72 h, and closes the first.
func TestAContestedCodesAgeCountsWhenTheRecoveryBegins(t *testing.T) {
	contested := func() *testOwnerRecovery {
		world := newTestOwnerRecovery(t)
		world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(world.owner, world.codeN), world.adminB, world.adminC)
		return world
	}
	world := contested()
	phone, tablet := world.ownerDevice("owner phone"), world.ownerDevice("owner tablet")
	early := world.beginAt(world.codeTimeMs+26*testConfigDayMs, phone)
	world.says("begun on day 26", early, SidecarStopByOwner, false, true)
	if againMs := world.log.State().RecoveryRule(early).AgainMs; againMs != world.codeTimeMs+28*testConfigDayMs {
		t.Errorf("begun again from %d, the code is of %d", againMs, world.codeTimeMs)
	}
	world.wait(3 * testConfigDayMs)
	world.staysOut("begun on day 26, on day 29", early, phone, ErrConfigAuthority)
	world.says("begun on day 26, on day 29", early, SidecarStopByOwner, false, true)
	world.foldAll()
	again := world.begin(world.key, tablet)
	world.says("begun on day 29", again, SidecarStopByOwner, true, false)
	world.staysOut("begun on day 29, at once", again, tablet, ErrConfigRule)
	world.wait(3 * testConfigDayMs)
	world.goesIn("begun on day 29", again, tablet)
	if window, ok := world.log.State().RecoveryWindow(early); !ok || window.Closed != ConfigProposalVoided {
		t.Errorf("the first recovery: %+v", window)
	}

	world = contested()
	early = world.beginAt(world.codeTimeMs+28*testConfigDayMs-1, phone)
	world.says("begun a millisecond short of day 28", early, SidecarStopByOwner, false, true)
	if verdict := world.cosign(world.adminC, early); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.wait(3 * testConfigDayMs)
	world.goesIn("begun short of day 28 and signed", early, phone)

	world = contested()
	first := world.beginAt(world.codeTimeMs+28*testConfigDayMs, phone)
	world.says("begun on day 28", first, SidecarStopByOwner, true, false)
	world.wait(3 * testConfigDayMs)
	world.goesIn("begun on day 28", first, phone)
}

// An Owner's own report of a compromise voids the code that the stolen device made.
func TestAnOwnersReportVoidsTheirCode(t *testing.T) {
	world := newTestOwnerRecovery(t)
	tablet := world.ownerDevice("owner tablet")
	world.signed(bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(tablet, nil, false, 0, 0), world.owner, world.adminB)
	stolenN := world.n + 1
	world.changeCode(world.owner, "made on the stolen device")
	world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(world.owner, stolenN), tablet, world.adminB)
	if binding := world.log.State().CurrentBinding(world.ownerMemberId); binding != nil {
		t.Errorf("the code stands: %v", binding)
	}
	world.everyReaderAgrees()
}

// Of two recoveries by one code the last begun goes in, where one signature is enough too, so a person with the code beats
// a thief who began before.
func TestTheLastRecoveryByACodeGoesIn(t *testing.T) {
	net := newTestConfigNet(t)
	net.turnTeamRolesOn()
	world := &testOwnerRecovery{testConfigTeam: &testConfigTeam{testConfigNet: net}, key: testConfigRecovery(net.ownerMemberId, "owner")}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(world.key))
	first, second := world.ownerDevice("first device"), world.ownerDevice("second device")
	older := world.begin(world.key, first)
	world.says("the first", older, SidecarStopByOwner, true, false)
	world.wait(2 * testConfigDayMs)
	newer := world.begin(world.key, second)
	world.says("the older", older, SidecarStopByOwner, false, true)
	world.says("the newer", newer, SidecarStopByOwner, true, false)
	world.wait(testConfigDayMs)
	world.staysOut("the older", older, first, ErrConfigAuthority)
	world.wait(2 * testConfigDayMs)
	world.goesIn("the newer", newer, second)
	if window, ok := net.log.State().RecoveryWindow(older); !ok || window.Closed != ConfigProposalVoided {
		t.Errorf("the older: %+v", window)
	}
}

// A recovery that no longer goes in by the code alone never does again: what its person was told stays true. Begun again
// on the same device it does.
func TestARecoveryNeverGetsAloneBack(t *testing.T) {
	t.Run("the newer one was stopped", func(t *testing.T) {
		world := newTestOwnerRecovery(t)
		phone := world.ownerDevice("owner phone")
		older := world.begin(world.key, phone)
		newer := world.begin(world.key, world.ownerDevice("thief's device"))
		world.says("while the newer one waits", older, SidecarStopByOwner, false, true)
		world.mustPost(world.owner, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(newer))
		world.staysSigned("the newer one was stopped", older, phone)
	})
	t.Run("the suspension ended", func(t *testing.T) {
		world := newTestOwnerRecovery(t)
		world.secondOwner()
		phone := world.ownerDevice("owner phone")
		proposalId := world.begin(world.key, phone)
		world.signed(bridge.SignedType_SIGNED_SUSPEND, world.suspension(world.ownerMemberId, "the first Owner"), world.adminB, world.adminC)
		world.says("suspended", proposalId, SidecarStopByOwner, false, true)
		if againMs := world.log.State().RecoveryRule(proposalId).AgainMs; againMs != 0 {
			t.Errorf("a suspended Owner begins again from %d", againMs)
		}
		world.signed(bridge.SignedType_SIGNED_UNSUSPEND, world.suspensionsEnd(world.ownerMemberId, "the first Owner"), world.adminB, world.adminC)
		world.staysSigned("the suspension ended", proposalId, phone)
	})
	t.Run("what the device that contested it signed is void", func(t *testing.T) {
		world := newTestOwnerRecovery(t)
		thief := world.letIn("thief's device")
		phone := world.ownerDevice("owner phone")
		proposalId := world.begin(world.key, phone)
		contestN := world.n + 1
		world.mustPost(thief, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
		world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(thief, contestN), world.owner, world.adminB)
		world.staysSigned("what the device that contested it signed is void", proposalId, phone)
	})
	t.Run("the code grew old", func(t *testing.T) {
		world := newTestOwnerRecovery(t)
		world.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.compromise(world.owner, world.codeN), world.adminB, world.adminC)
		phone := world.ownerDevice("owner phone")
		proposalId := world.beginAt(world.codeTimeMs+26*testConfigDayMs, phone)
		world.staysSigned("the code grew old", proposalId, phone)
	})
	t.Run("one signature is enough now", func(t *testing.T) {
		world := newTestOwnerRecovery(t)
		thief := world.letIn("thief's device")
		phone := world.ownerDevice("owner phone")
		proposalId := world.begin(world.key, phone)
		world.mustPost(thief, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
		set := world.adminSet(0)
		set.Admins = set.Admins[:1]
		world.signed(bridge.SignedType_SIGNED_ADMIN_SET, set, world.owner, world.adminB)
		if needed, _ := world.log.State().Threshold(); needed != 1 {
			t.Fatalf("%d signatures", needed)
		}
		world.staysSigned("one signature is enough now", proposalId, phone)
	})
	t.Run("the network got team_roles", func(t *testing.T) {
		world := newTestOwnerRecoveryOf(newTestConfigTeam(t))
		phone := world.ownerDevice("owner phone")
		proposalId := world.begin(world.key, phone)
		if rule := world.log.State().RecoveryRule(proposalId); rule.Alone || !rule.NeedsSignature || rule.AgainMs != 0 {
			t.Errorf("before team_roles: %+v", rule)
		}
		world.turnTeamRolesOn()
		world.staysSigned("the network got team_roles", proposalId, phone)
	})
	t.Run("they are an Owner again", func(t *testing.T) {
		world := newTestOwnerRecovery(t)
		world.secondOwner()
		phone := world.ownerDevice("owner phone")
		proposalId := world.begin(world.key, phone)
		world.signed(bridge.SignedType_SIGNED_ADMIN_SET, world.ownersSet(bridge.MemberRole_MEMBER_ROLE_ADMIN), world.adminB, world.adminC)
		world.signed(bridge.SignedType_SIGNED_ADMIN_SET, world.ownersSet(bridge.MemberRole_MEMBER_ROLE_OWNER), world.adminB, world.adminC)
		if rule := world.log.State().RecoveryRule(proposalId); rule.Alone {
			t.Errorf("a recovery that closed with the role: %+v", rule)
		}
		world.wait(3 * testConfigDayMs)
		world.staysOut("they are an Owner again", proposalId, phone, ErrConfigRule)
	})
}

// A device that the code let in, about to be removed by a statement that a code signed, stops that where only a code and
// an Admin signed it, and doesn't where another device of an Owner's did.
func TestARecoveredDevicesVetoOfItsOwnRemoval(t *testing.T) {
	for _, byOwner := range []bool{false, true} {
		world := newTestOwnerRecovery(t)
		keyB := testConfigRecovery(world.adminB.memberId, "b")
		world.signed(bridge.SignedType_SIGNED_RECOVERY_BIND, world.recoveryBind(keyB), world.adminB, world.adminC)
		phone := world.letIn("owner phone")
		proposed := world.postByRecovery(keyB, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
			world.longProposal(bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)))
		if !proposed.Accepted() {
			t.Fatal(proposed.Refusal)
		}
		proposalId, cosigner := proposed.StatementId[:], world.adminC
		if byOwner {
			cosigner = world.owner
		}
		if verdict := world.cosign(cosigner, proposalId); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		if byOwner {
			world.mustRefuse(phone, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId), ErrConfigAuthority)
		} else {
			world.mustPost(phone, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))
		}
		world.wait(3 * testConfigDayMs)
		if verdict := world.activate(proposalId); verdict.Accepted() != byOwner || (world.log.State().SidecarRow(phone.sidecarId).GetRevokedAt() != 0) != byOwner {
			t.Errorf("signed by an Owner's device %t: %v", byOwner, verdict.Refusal)
		}
		world.everyReaderAgrees()
	}
}

// A thief's device that the code let in can't suspend its way past the Owner's return: neither the Owner as a person, nor
// the device that waits, nor the one that came in after it. With an Admin beside it, it can, and the Owner's newer device
// alone suspends the thief's.
func TestARecoveredDeviceDoesNotSuspendTheNext(t *testing.T) {
	world := newTestOwnerRecovery(t)
	thief := world.letIn("thief's device")
	phone := world.ownerDevice("owner phone")
	proposalId := world.begin(world.key, phone)
	world.mustRefuse(thief, bridge.SignedType_SIGNED_SUSPEND, world.suspension(world.ownerMemberId, "person"), ErrConfigAuthority)
	world.mustRefuse(thief, bridge.SignedType_SIGNED_SUSPEND, world.suspension(phone.sidecarId, "waiting"), ErrConfigAuthority)
	world.wait(3 * testConfigDayMs)
	world.goesIn("the Owner's phone", proposalId, phone)
	world.mustRefuse(thief, bridge.SignedType_SIGNED_SUSPEND, world.suspension(phone.sidecarId, "the next one"), ErrConfigAuthority)
	world.mustPost(phone, bridge.SignedType_SIGNED_SUSPEND, world.suspension(thief.sidecarId, "the thief's"))
	if state := world.log.State(); !state.Suspended(thief.sidecarId) || state.Suspended(phone.sidecarId) {
		t.Error("the Owner's phone doesn't suspend the thief's device")
	}
	world.everyReaderAgrees()

	world = newTestOwnerRecovery(t)
	thief, phone = world.letIn("thief's device"), world.letIn("owner phone")
	world.signed(bridge.SignedType_SIGNED_SUSPEND, world.suspension(phone.sidecarId, "with an admin"), thief, world.adminB)
	if !world.log.State().Suspended(phone.sidecarId) {
		t.Error("an Owner's device and an Admin's suspend nothing")
	}
}

// One stolen device, an Owner's too, suspends nobody who manages the network, nor their device that waits to be let in,
// nor ends such a suspension: with nobody left whose signature counts, nobody could take it out. Two people can, and one
// Admin alone suspends a plain member and that member's waiting device.
func TestOneDeviceSuspendsNobodyWhoManagesTheNetwork(t *testing.T) {
	world := newTestOwnerRecovery(t)
	member, _ := world.consentedMember("m")
	bPhone := world.device("b phone", world.adminB.memberId)
	if proposed, _ := world.propose(world.adminB, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(bPhone, nil, false, 0, 0)); !proposed.Accepted() || proposed.Completed() {
		t.Fatalf("an Admin's device that waits: %v", proposed.Refusal)
	}
	for subjectId, what := range map[Id]string{world.adminB.memberId: "an Admin", bPhone.sidecarId: "their waiting device"} {
		for _, stolen := range []testConfigDevice{world.owner, world.adminC} {
			world.mustRefuse(stolen, bridge.SignedType_SIGNED_SUSPEND, world.suspension(subjectId, what), ErrConfigAuthority)
		}
		world.signed(bridge.SignedType_SIGNED_SUSPEND, world.suspension(subjectId, what), world.owner, world.adminC)
		world.mustRefuse(world.owner, bridge.SignedType_SIGNED_UNSUSPEND, world.suspensionsEnd(subjectId, what), ErrConfigAuthority)
		if subjectId == world.adminB.memberId {
			if verdict, _ := world.propose(world.adminB, bridge.SignedType_SIGNED_ADMIN_SET, world.adminSet(2)); verdict.Accepted() {
				t.Error("a suspended Admin signs")
			}
		}
		world.signed(bridge.SignedType_SIGNED_UNSUSPEND, world.suspensionsEnd(subjectId, what), world.owner, world.adminC)
	}
	for subjectId, what := range map[Id]string{member: "a member", testConfigId("a device nobody asked for"): "no device"} {
		world.mustPost(world.adminB, bridge.SignedType_SIGNED_SUSPEND, world.suspension(subjectId, what))
		world.mustPost(world.adminB, bridge.SignedType_SIGNED_UNSUSPEND, world.suspensionsEnd(subjectId, what))
	}
	world.everyReaderAgrees()

	// readers without the feature take it, so whoever keeps the log refuses it
	team := newTestConfigTeam(t)
	member, _ = team.consentedMember("m")
	before := &testOwnerRecovery{testConfigTeam: team}
	for _, test := range []struct {
		body       proto.Message
		signedType bridge.SignedType
		want       error
	}{
		{body: before.suspension(team.adminB.memberId, "an Admin"), signedType: bridge.SignedType_SIGNED_SUSPEND, want: ErrConfigAuthority},
		{body: before.suspensionsEnd(team.adminB.memberId, "an Admin"), signedType: bridge.SignedType_SIGNED_UNSUSPEND, want: ErrConfigAuthority},
		{body: before.suspension(member, "a member"), signedType: bridge.SignedType_SIGNED_SUSPEND, want: nil},
	} {
		if err := team.log.State().CheckOwnerSigned(team.sign(team.owner, test.signedType, test.body), team.timeMs+1000); !errors.Is(err, test.want) {
			t.Errorf("%s before team_roles: %v, want %v", test.signedType, err, test.want)
		}
	}
}

// Nobody is suspended as a person where too few others are left to end it: not an only Owner by their own device, alone or
// beside an Admin who is suspended already. With an Admin left who can end it, they are.
func TestNoSuspensionShutsTheNetworkForGood(t *testing.T) {
	net := newTestConfigNet(t)
	world := &testOwnerRecovery{testConfigTeam: &testConfigTeam{testConfigNet: net}}
	alone := world.suspension(net.ownerMemberId, "alone")
	// readers without the feature take it, so whoever keeps the log refuses it
	if err := net.log.State().CheckOwnerSigned(net.sign(net.owner, bridge.SignedType_SIGNED_SUSPEND, alone), net.timeMs+1000); !errors.Is(err, errConfigSuspendsForGood) {
		t.Errorf("an only Owner before team_roles: %v", err)
	}
	net.turnTeamRolesOn()
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SUSPEND, world.suspension(net.ownerMemberId, "alone"), errConfigSuspendsForGood)
	if proposed, _ := world.propose(net.owner, bridge.SignedType_SIGNED_SUSPEND, world.suspension(net.ownerMemberId, "proposed")); proposed.Completed() {
		t.Error("an only Owner is suspended by a proposal")
	}

	net = newTestConfigNet(t)
	admin := net.admitAdmin("admin")
	net.turnTeamRolesOn()
	world = &testOwnerRecovery{testConfigTeam: &testConfigTeam{testConfigNet: net}}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, world.suspension(admin.memberId, "the Admin"))
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SUSPEND, world.suspension(net.ownerMemberId, "the Owner"), errConfigSuspendsForGood)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, world.suspensionsEnd(admin.memberId, "the Admin"))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, world.suspension(net.ownerMemberId, "the Owner"))
	net.mustPost(admin, bridge.SignedType_SIGNED_UNSUSPEND, world.suspensionsEnd(net.ownerMemberId, "the Owner"))
	if net.log.State().Suspended(net.owner.sidecarId) {
		t.Error("the Admin doesn't end the Owner's suspension")
	}
	world.everyReaderAgrees()
}

// While an Owner is suspended as a person their code signs nothing: it begins nothing, a recovery of theirs neither, and
// one that waits doesn't go in.
func TestASuspendedPersonsCodeSignsNothing(t *testing.T) {
	world := newTestOwnerRecovery(t)
	world.secondOwner()
	phone := world.ownerDevice("owner phone")
	proposalId := world.begin(world.key, phone)
	world.signed(bridge.SignedType_SIGNED_SUSPEND, world.suspension(world.ownerMemberId, "the first Owner"), world.adminB, world.adminC)
	for _, test := range []struct {
		what       string
		signedType bridge.SignedType
		body       proto.Message
	}{
		{what: "the other Owner's removal", signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE, body: &bridge.MemberRevoke{Header: world.header(), MemberId: world.adminB.memberId.Bytes()}},
		{what: "a recovery", signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT, body: world.admission(world.ownerDevice("owner tablet"), nil, false, 0, 0)},
	} {
		begun := world.postByRecovery(world.key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, world.longProposal(test.signedType, test.body))
		if begun.Accepted() || !errors.Is(begun.Refusal, ErrConfigAuthority) {
			t.Errorf("a suspended Owner's code begins %s: %v", test.what, begun.Refusal)
		}
	}
	world.wait(3 * testConfigDayMs)
	world.staysOut("suspended", proposalId, phone, ErrConfigAuthority)
}

// A veto that only contests a recovery stops nobody's log: passed around and never logged, no device holds it. One by a
// device of the Owner's that no code let in is held, and stops the log that would let the thief in.
func TestOnlyAFullVetoIsHeldOffTheLog(t *testing.T) {
	world := newTestOwnerRecovery(t)
	sameCode := world.letIn("let in by the code")
	phone := world.ownerDevice("owner phone")
	proposalId := world.begin(world.key, phone)
	contested, stopped := world.newReader(), world.newReader()
	if err := contested.HoldVeto(world.sign(sameCode, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))); !errors.Is(err, ErrConfigRule) {
		t.Errorf("a contest off the log: %v", err)
	}
	if err := stopped.HoldVeto(world.sign(world.owner, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId))); err != nil {
		t.Fatal(err)
	}
	from := world.n
	world.wait(3 * testConfigDayMs)
	world.goesIn("the Owner's phone", proposalId, phone)
	follow := func(reader *ConfigLog) error {
		for _, entryBytes := range world.entries[from:] {
			if _, err := reader.Apply(entryBytes, world.source); err != nil {
				return err
			}
		}
		return nil
	}
	if err := follow(contested); err != nil {
		t.Errorf("a reader told of a contest: %v", err)
	}
	if err := follow(stopped); !errors.Is(err, ErrConfigFork) {
		t.Errorf("a reader told of a veto: %v", err)
	}
}

// A recovery that names a device the network already holds protects it from nothing.
func TestARecoveryShieldsNoDeviceThatIsIn(t *testing.T) {
	world := newTestOwnerRecovery(t)
	_, laptop := world.consentedMember("m")
	named := laptop
	named.memberId = world.ownerMemberId
	world.postByRecovery(world.key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, world.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(named, nil, false, 0, 0)))
	world.mustPost(world.adminB, bridge.SignedType_SIGNED_SUSPEND, world.suspension(laptop.sidecarId, "stolen"))
	world.mustPost(world.adminB, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if world.log.State().SidecarRow(laptop.sidecarId).GetRevokedAt() == 0 {
		t.Error("the stolen laptop stays")
	}
	world.everyReaderAgrees()
}

// In a network whose readers don't know team_roles, whoever keeps the log refuses what they would take: an Admin's veto of
// an Owner's recovery, one by a device that the code let in, and the activation by a suspended person's code.
func TestTheLogsKeeperHoldsAnOwnersRecoveryBeforeTeamRoles(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("admin")
	key := testConfigRecovery(net.ownerMemberId, "owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	world := &testOwnerRecovery{testConfigTeam: &testConfigTeam{testConfigNet: net}, key: key}
	sameCode, phone := world.letIn("let in by the code"), world.ownerDevice("owner phone")
	proposalId := world.begin(key, phone)
	state := net.log.State()
	if rule := state.RecoveryRule(proposalId); rule.Alone || rule.NeedsSignature {
		t.Errorf("one signature is enough there: %+v", rule)
	}
	for _, test := range []struct {
		device testConfigDevice
		want   error
	}{{device: admin, want: ErrConfigNeedsOwner}, {device: sameCode, want: ErrConfigNeedsOwner}, {device: net.owner, want: nil}} {
		if err := state.CheckOwnerSigned(net.sign(test.device, bridge.SignedType_SIGNED_RECOVERY_VETO, world.veto(proposalId)), net.timeMs+1000); !errors.Is(err, test.want) {
			t.Errorf("a veto by %v: %v, want %v", test.device.sidecarId, err, test.want)
		}
	}
	net.wait(3 * testConfigDayMs)
	tick := &bridge.ApiTick{ActivatedProposalIds: [][]byte{proposalId}}
	if err := net.log.CheckTick(tick, net.timeMs+1000); err != nil {
		t.Errorf("the activation: %v", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, world.suspension(net.ownerMemberId, "person"))
	if err := net.log.CheckTick(tick, net.timeMs+1000); !errors.Is(err, ErrConfigAuthority) {
		t.Errorf("the activation by a suspended person's code: %v", err)
	}
}
