// The acts a person signed that wait for other Owners or Admins: told while they wait, for whom and until when, and how
// they ended.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device of a Team that asks for two signatures, whose person revoked their other device as lost: the world, the
// proposal it posted and the entry that carries it, not applied yet.
func newOwnProposalWorld(t *testing.T) (*revokeTestWorld, *protocol.AuthorityProposal, func(entry *SidecarAuthorityEntry)) {
	t.Helper()
	world := newRevokeTestWorld(t)
	world.authority.edit(func() { world.authority.signatures[world.otherId] = 2 })
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	if err != nil || revocation.Entry != nil || len(revocation.ProposalId) == 0 {
		t.Fatalf("the revocation: %+v, %v", revocation, err)
	}
	signed, proposal := world.posted(t)[0], &protocol.AuthorityProposal{}
	postedBody(t, signed, proposal)
	return world, proposal, ownProposalEntry(world, signed)
}

// The entry that carries signed, a statement of this world's device.
func ownProposalEntry(world *revokeTestWorld, signed *bridge.Signed) func(entry *SidecarAuthorityEntry) {
	return func(entry *SidecarAuthorityEntry) {
		entry.Kind, entry.Signed = uint32(bridge.AuthEntryKindStatement), signed
		entry.Signers = []ConfigSigner{alarmTestSigner(world.sidecar.currentIdentity().SidecarId)}
	}
}

// The one act that waits or waited, as the approvals list it.
func ownProposalStanding(t *testing.T, sidecar *Sidecar) (*SidecarApprovalItem, *SidecarProposalStanding) {
	t.Helper()
	items := testPendingOfKind(t, sidecar, SidecarApprovalProposal)
	if len(items) != 1 || items[0].Proposal == nil {
		t.Fatalf("%d acts listed", len(items))
	}
	return items[0], items[0].Proposal
}

// A revocation in the log as a proposal is no revocation yet: it is listed as waiting, with its end, from the moment it
// was posted, and the person is told at the signature that completes it.
func TestARevocationThatWaitsForOthersIsToldUntilItTakesEffect(t *testing.T) {
	world, proposal, carried := newOwnProposalWorld(t)
	for _, read := range []bool{false, true} {
		if read {
			world.apply(carried)
			// another member's device is revoked meanwhile
			world.apply(func(entry *SidecarAuthorityEntry) {
				body, _ := proto.Marshal(&bridge.SidecarRevoke{SidecarId: NewId().Bytes()})
				entry.Effects = []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: body}}
			})
		}
		item, standing := ownProposalStanding(t, world.sidecar)
		notAfter := time.UnixMilli(proposal.GetHeader().GetNotAfterMs())
		if standing.Outcome != SidecarProposalWaiting || !standing.NotAfter.Equal(notAfter) || len(item.Decisions) != 0 ||
			*item.SidecarId != world.otherId || !strings.Contains(standing.Text, "has not taken effect") ||
			!strings.Contains(standing.Text, notAfter.UTC().Format("2006-01-02 15:04 UTC")) {
			t.Fatalf("read %t: %+v %+v", read, item, standing)
		}
	}
	before := len(world.events.of(SidecarEventApprovalPending))
	completing := world.apply(func(entry *SidecarAuthorityEntry) {
		entry.Effects = []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: proposal.GetStatement()}}
	})
	item, standing := ownProposalStanding(t, world.sidecar)
	if standing.Outcome != SidecarProposalEffective || standing.EndedAt != completing.Pin.GetVersion() || !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) ||
		!strings.Contains(standing.Text, "took effect") {
		t.Fatalf("at the completing signature: %+v %+v", item, standing)
	}
	if events := world.events.of(SidecarEventApprovalPending)[before:]; len(events) != 1 || *events[0].ApprovalId != item.ApprovalId {
		t.Fatalf("the events at the end: %+v", events)
	}
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.apply(nil)
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalProposal); len(items) != 0 {
		t.Fatalf("a notice taken away is back: %+v", items)
	}
}

// A log that a test can put out of reach.
type ownProposalCatchUp struct {
	SidecarAuthority
	err error
}

// The error set, nil while the log is in reach.
func (self *ownProposalCatchUp) CatchUp(ctx context.Context) error {
	return self.err
}

// Signatures that never come: the person is told once the log passed the act's time, or once it was read after that time,
// never by the device's clock alone, since a log out of reach may hold the signature that completed it.
func TestARevocationThatOthersNeverSignedIsToldToHaveLapsed(t *testing.T) {
	for _, byEntry := range []bool{true, false} {
		world, proposal, carried := newOwnProposalWorld(t)
		world.apply(carried)
		before := len(world.events.of(SidecarEventApprovalPending))
		world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
		if byEntry {
			world.apply(nil)
		} else {
			world.sidecar.ctx = t.Context()
			log := &ownProposalCatchUp{SidecarAuthority: world.authority, err: errors.New("out of reach")}
			t.Cleanup(world.sidecar.InstallAuthority(log))
			world.sidecar.readLapsedProposals()
			if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != SidecarProposalWaiting || !strings.Contains(standing.Text, "has yet to read how it ended") {
				t.Fatalf("while the log is out of reach: %+v", standing)
			}
			log.err = nil
			world.sidecar.readLapsedProposals()
		}
		item, standing := ownProposalStanding(t, world.sidecar)
		if standing.Outcome != SidecarProposalLapsed || !strings.Contains(standing.Text, "is not revoked") {
			t.Fatalf("by entry %t: %+v", byEntry, standing)
		}
		if events := world.events.of(SidecarEventApprovalPending)[before:]; len(events) != 1 || *events[0].ApprovalId != item.ApprovalId {
			t.Fatalf("by entry %t: the events: %+v", byEntry, events)
		}
		if len(proposal.GetStatement()) == 0 {
			t.Fatal("no statement")
		}
	}
}

// The test world's clock, which keeps how long each timer waits.
type ownProposalClock struct {
	*identityTestClock
	timeouts []time.Duration
}

func (self *ownProposalClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	self.timeouts = append(self.timeouts, timeout)
	return self.identityTestClock.AfterFunc(timeout, function)
}

// Core secrets that a test can keep from being read or written, as a locked key store and a full disk do.
type ownProposalSecrets struct {
	SidecarSecrets
	getErr error
	putErr error
}

func (self *ownProposalSecrets) Get(name string) ([]byte, error) {
	if self.getErr != nil {
		return nil, self.getErr
	}
	return self.SidecarSecrets.Get(name)
}

func (self *ownProposalSecrets) Put(name string, value []byte) error {
	if self.putErr != nil {
		return self.putErr
	}
	return self.SidecarSecrets.Put(name, value)
}

// An act whose time is over and whose end the device could not record is looked at again after a wait: not at once, which
// would read the network's log over and over for as long as the disk is full, and not never.
func TestALapsedActThatIsNotRecordedIsReadAgainAfterAWait(t *testing.T) {
	for _, locked := range []bool{false, true} {
		world, _, carried := newOwnProposalWorld(t)
		world.apply(carried)
		world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
		world.sidecar.ctx = t.Context()
		t.Cleanup(world.sidecar.InstallAuthority(&ownProposalCatchUp{SidecarAuthority: world.authority}))
		clock := &ownProposalClock{identityTestClock: world.clock}
		secrets := &ownProposalSecrets{SidecarSecrets: world.sidecar.currentCoreSecrets()}
		world.sidecar.clock, world.sidecar.coreSecrets = clock, secrets
		if locked {
			secrets.getErr = ErrSidecarStoreLocked
		} else {
			secrets.putErr = errors.New("no space left on the device")
		}
		world.sidecar.readLapsedProposals()
		// the bound of the log's read, then the next look
		retry := world.sidecar.settings.alarmSettings().ProposalLapseRetryInterval
		if !slices.Equal(clock.timeouts, []time.Duration{retry, retry}) {
			t.Fatalf("locked %t: the timers after an end that was not recorded: %v", locked, clock.timeouts)
		}
		secrets.getErr, secrets.putErr = nil, nil
		world.sidecar.readLapsedProposals()
		if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != SidecarProposalLapsed {
			t.Fatalf("locked %t: once it is recorded: %+v", locked, standing)
		}
		if len(clock.timeouts) != 3 {
			t.Fatalf("locked %t: with nothing left to wait for: %v", locked, clock.timeouts)
		}
	}
}

// An alarm answered with a revocation that others never signed is asked again: its device still stands.
func TestAnAlarmWhoseRevocationOthersNeverSignedIsAskedAgain(t *testing.T) {
	world := newRevokeTestWorld(t)
	byAdmin := NewId()
	world.admit(byAdmin, world.memberId, world.n+1)
	world.apply(func(entry *SidecarAuthorityEntry) {
		entry.Effects = []*SidecarAuthorityEffect{alarmTestAdmit(t, byAdmin, world.memberId, alarmTestSigner(NewId()))}
	})
	world.authority.edit(func() { world.authority.signatures[byAdmin] = 2 })
	alarm := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm)[0]
	if err := world.sidecar.DecideApproval(t.Context(), alarm.ApprovalId, SidecarDecisionRevoke, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.apply(ownProposalEntry(world, world.posted(t)[0]))
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm); len(items) != 0 {
		t.Fatalf("asked while the others may still sign: %+v", items)
	}
	world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
	world.apply(nil)
	items := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm)
	if len(items) != 1 || items[0].ApprovalId == alarm.ApprovalId || !slices.Contains(items[0].Decisions, SidecarDecisionRevoke) {
		t.Fatalf("asked again: %+v", items)
	}
	if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != SidecarProposalLapsed {
		t.Fatalf("the act: %+v", standing)
	}
}

// A proposal whose post was lost and then refused never reached the log, which the person who signed it reads.
func TestAProposalThatNeverLandedIsTold(t *testing.T) {
	world := newRevokeTestWorld(t)
	world.authority.edit(func() { world.authority.signatures[world.otherId] = 2 })
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	world.deltaApi.answers = []string{"lost", "refused"}
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != SidecarProposalRefused || !strings.Contains(standing.Text, "is not revoked") {
		t.Fatalf("a refused proposal: %+v", standing)
	}
}

// A revocation made from the devices list whose answer was lost, and which was then refused or lapsed, tells the person
// that the device stands, once: at the refusal, and for one whose time ended once the log was read, which may hold it.
// One that another device's revocation did meanwhile tells nothing.
func TestARevocationThatNeverLandedIsTold(t *testing.T) {
	for _, test := range []struct {
		answers []string
		late    bool
		revoked bool
		outcome string
	}{
		{answers: []string{"lost", "refused"}, outcome: SidecarProposalRefused},
		{answers: []string{"lost"}, late: true, outcome: SidecarProposalLapsed},
		{answers: []string{"lost", "refused"}, revoked: true},
	} {
		world := newRevokeTestWorld(t)
		plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		world.deltaApi.answers = test.answers
		if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatal(err)
		}
		before := len(world.events.of(SidecarEventApprovalPending))
		if test.late {
			world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
		}
		if test.revoked {
			world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = 9 })
		}
		for range 2 {
			if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if test.late {
			if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != SidecarProposalWaiting || !strings.Contains(standing.Text, "has yet to read whether the network took it") ||
				len(world.events.of(SidecarEventApprovalPending)) != before {
				t.Fatalf("before the log was read: %+v", standing)
			}
			world.sidecar.ctx = t.Context()
			world.sidecar.readLapsedProposals()
			world.sidecar.readLapsedProposals()
		}
		events := world.events.of(SidecarEventApprovalPending)[before:]
		if test.revoked {
			if items := testPendingOfKind(t, world.sidecar, SidecarApprovalProposal); len(items) != 0 || len(events) != 0 {
				t.Fatalf("a device revoked by another signature: %+v %+v", items, events)
			}
			continue
		}
		item, standing := ownProposalStanding(t, world.sidecar)
		if standing.Outcome != test.outcome || len(item.ProposalId) != 0 || !strings.Contains(standing.Text, "is not revoked") || strings.Contains(standing.Text, "signatures") {
			t.Fatalf("%+v: %+v %+v", test, item, standing)
		}
		if len(events) != 1 || *events[0].ApprovalId != item.ApprovalId {
			t.Fatalf("%+v: the events: %+v", test, events)
		}
	}
}

// An alarm's revocation whose answer was lost is asked again as its time ends, and the person answers again. What this
// device then reads of the first one leaves that newer answer alone.
func TestAnAlarmAnsweredAgainIsNotAskedOnceMoreAsTheLogIsRead(t *testing.T) {
	world := newRevokeTestWorld(t)
	byAdmin := NewId()
	world.admit(byAdmin, world.memberId, world.n+1)
	world.apply(func(entry *SidecarAuthorityEntry) {
		entry.Effects = []*SidecarAuthorityEffect{alarmTestAdmit(t, byAdmin, world.memberId, alarmTestSigner(NewId()))}
	})
	world.authority.edit(func() { world.authority.signatures[byAdmin] = 2 })
	alarm := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm)[0]
	world.deltaApi.answersNext("lost")
	if err := world.sidecar.DecideApproval(t.Context(), alarm.ApprovalId, SidecarDecisionRevoke, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
	if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	again := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm)
	if len(again) != 1 {
		t.Fatalf("asked %d times as the first answer's time ended", len(again))
	}
	if err := world.sidecar.DecideApproval(t.Context(), again[0].ApprovalId, SidecarDecisionRevoke, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.sidecar.settleOwnProposals(world.authority, nil, true)
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm); len(items) != 0 {
		t.Fatalf("asked a third time while the second answer waits for others: %+v", items)
	}
	outcomes := []string{}
	for _, item := range testPendingOfKind(t, world.sidecar, SidecarApprovalProposal) {
		outcomes = append(outcomes, item.Proposal.Outcome)
	}
	slices.Sort(outcomes)
	if !slices.Equal(outcomes, []string{SidecarProposalLapsed, SidecarProposalWaiting}) {
		t.Fatalf("the two revocations stand as %v", outcomes)
	}
}

// The verified log names who signed an open proposal, whose signature still counts and how many it takes, and then that
// it completed. The member an act is about signs none of it.
func TestAProposalsProgressNamesWhoMaySign(t *testing.T) {
	team := newTestConfigTeam(t)
	member, _ := team.consentedMember("cleo")
	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, member))
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	waiting := []Id{team.adminB.memberId, team.adminC.memberId}
	slices.SortFunc(waiting, func(a Id, b Id) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
	progress := team.log.State().proposalProgress(proposalId)
	if progress == nil || progress.Closed != 0 || progress.Missing != 1 || !slices.Equal(progress.SignedBy, []Id{team.ownerMemberId}) ||
		!slices.Equal(progress.WaitsFor, waiting) {
		t.Fatalf("while it waits: %+v", progress)
	}
	// where a lost post's answer is read from
	state := team.log.State()
	if position, found := state.ringFind(state.n+1, [32]byte(proposalId)); !found || position != state.n {
		t.Fatalf("the proposal landed at %d, %t", position, found)
	}
	if verdict := team.cosign(team.adminB, proposalId); verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if progress := team.log.State().proposalProgress(proposalId); progress == nil || progress.Closed != ConfigProposalCompleted || progress.ClosedAt == 0 {
		t.Fatalf("once it completed: %+v", progress)
	}
	if progress := team.log.State().proposalProgress(bytes.Repeat([]byte{7}, 32)); progress != nil {
		t.Fatalf("an unknown proposal: %+v", progress)
	}
	verdict, proposalId = team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: team.header(), MemberId: team.adminC.memberId.Bytes()})
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if progress := team.log.State().proposalProgress(proposalId); progress == nil || slices.Contains(progress.WaitsFor, team.adminC.memberId) ||
		!slices.Contains(progress.WaitsFor, team.adminB.memberId) {
		t.Fatalf("a member's removal: %+v", progress)
	}
}

// An authority that answers a proposal's progress, and where a statement landed, as a test sets them.
type ownProposalProgress struct {
	SidecarAuthority
	progress *SidecarProposalProgress
	landedAt uint64
	// the statements before it, in time, are forgotten
	remembersFrom time.Time
}

// Remembers what landed since the test's time.
func (self *ownProposalProgress) RemembersStatementsSince(at time.Time) bool {
	return !at.Before(self.remembersFrom)
}

// Where the statement landed, false while nowhere.
func (self *ownProposalProgress) StatementPosition(statementId []byte) (uint64, bool) {
	return self.landedAt, self.landedAt != 0
}

// The progress set, whichever proposal is asked for.
func (self *ownProposalProgress) ProposalProgress(proposalId []byte) (*SidecarProposalProgress, bool) {
	return self.progress, true
}

// A proposal that closed while this device was away ends as the verified state says, and where that state no longer
// holds it, as far as the state still shows what the act was to bring.
func TestAProposalThatClosedWhileAwayIsToldFromTheState(t *testing.T) {
	for _, test := range []struct {
		progress *SidecarProposalProgress
		over     bool
		revoked  bool
		outcome  string
	}{
		{progress: &SidecarProposalProgress{Missing: 1}, outcome: SidecarProposalWaiting},
		{progress: &SidecarProposalProgress{Closed: ConfigProposalCompleted, ClosedAt: 9}, outcome: SidecarProposalEffective},
		{progress: &SidecarProposalProgress{Closed: ConfigProposalVetoed, ClosedAt: 9}, outcome: SidecarProposalVetoed},
		{progress: &SidecarProposalProgress{Closed: ConfigProposalVoided, ClosedAt: 9}, outcome: SidecarProposalRefused},
		{progress: &SidecarProposalProgress{Missing: 1}, over: true, outcome: SidecarProposalLapsed},
		{outcome: SidecarProposalWaiting},
		{over: true, outcome: SidecarProposalLapsed},
		{over: true, revoked: true, outcome: SidecarProposalEffective},
	} {
		world, _, carried := newOwnProposalWorld(t)
		world.apply(carried)
		if test.over {
			world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
		}
		if test.revoked {
			world.editRow(world.otherId, func(row *bridge.SidecarRow) { row.RevokedAt = 9 })
		}
		world.sidecar.settleOwnProposals(&ownProposalProgress{SidecarAuthority: world.authority, progress: test.progress}, nil, true)
		if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != test.outcome {
			t.Errorf("%+v: %+v", test, standing)
		}
	}
}

// The state names the place of a proposal whose answer was lost before this device was handed its entry. The person
// takes the notice of its end away, and the entry, which comes then, doesn't bring it back.
func TestANoticeTakenAwayStaysAwayAsItsEntryComes(t *testing.T) {
	world := newRevokeTestWorld(t)
	world.authority.edit(func() { world.authority.signatures[world.otherId] = 2 })
	plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	world.deltaApi.answersNext("lost")
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	signed := world.posted(t)[0]
	world.apply(nil)
	world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
	if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.sidecar.settleOwnProposals(&ownProposalProgress{SidecarAuthority: world.authority, progress: &SidecarProposalProgress{Missing: 1}, landedAt: world.n + 1}, nil, true)
	item, standing := ownProposalStanding(t, world.sidecar)
	if standing.Outcome != SidecarProposalLapsed || item.Position != world.n+1 {
		t.Fatalf("read from the state: %+v %+v", item, standing)
	}
	if err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionDeny, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	// another act bounds the record meanwhile
	other := world.sidecar.ownProposalItem(bytes.Repeat([]byte{3}, 32), bridge.SignedType_SIGNED_ADMIN_SET, []byte{1}, world.sidecar.statementNotAfterMs(), 1)
	other.Decided, other.Proposal.Outcome = true, SidecarProposalEffective
	if _, err := world.sidecar.openOwnProposal(other); err != nil {
		t.Fatal(err)
	}
	world.apply(ownProposalEntry(world, signed))
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalProposal); len(items) != 0 {
		t.Fatalf("a notice taken away is back: %+v", items)
	}
}

// Every act that can wait for others names what it is and whom it is about, and a Worker's cleanup, which its own list
// answers for, tells nobody.
func TestEveryProposedActNamesWhatItIs(t *testing.T) {
	world := newRevokeTestWorld(t)
	deviceId, memberId := NewId(), NewId()
	for signedType, test := range map[bridge.SignedType]struct {
		statement proto.Message
		act       string
		subject   *Id
		silent    bool
	}{
		bridge.SignedType_SIGNED_SIDECAR_REVOKE: {statement: &bridge.SidecarRevoke{SidecarId: deviceId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED},
			act: "The revocation of device", subject: &deviceId, silent: true},
		bridge.SignedType_SIGNED_SIDECAR_ADMIT: {statement: &protocol.SidecarAdmit{SidecarId: deviceId.Bytes()}, act: "The admission of device", subject: &deviceId},
		bridge.SignedType_SIGNED_MEMBER_REVOKE: {statement: &bridge.MemberRevoke{MemberId: memberId.Bytes()}, act: "The removal of member", subject: &memberId},
		bridge.SignedType_SIGNED_MEMBER_ADMIT:  {statement: &protocol.MemberAdmit{MemberId: memberId.Bytes()}, act: "The new role of member", subject: &memberId},
		bridge.SignedType_SIGNED_ADMIN_SET:     {statement: &protocol.AdminSet{}, act: "Owners and Admins"},
		bridge.SignedType_SIGNED_INDEXER_SET: {statement: &protocol.IndexerSet{SidecarId: deviceId.Bytes(), Store: true},
			act: "as the holder of the network's storage", subject: &deviceId},
		bridge.SignedType_SIGNED_RECOVERY_BIND: {statement: &protocol.AdminSet{}, act: "recovery code"},
	} {
		statement, err := proto.Marshal(test.statement)
		if err != nil {
			t.Fatal(err)
		}
		item := world.sidecar.ownProposalItem(bytes.Repeat([]byte{1}, 32), signedType, statement, 1, 1)
		act, undone := item.proposalAct()
		named := test.subject == nil || strings.Contains(act, test.subject.String())
		if !strings.Contains(act, test.act) || !named || undone == "" || item.Proposal.Silent != test.silent || item.Decided != test.silent {
			t.Errorf("%s: %q %q %+v", signedType, act, undone, item)
		}
	}
}

// The answer to a revocation's post was lost, and the device was away until its time was over. The network had taken it:
// the person reads that it took effect, or how its proposal ended, and never that it lapsed before it landed.
func TestAStatementWhoseAnswerWasLostIsToldFromTheLog(t *testing.T) {
	for _, test := range []struct {
		signatures int
		progress   *SidecarProposalProgress
		outcome    string
		endedAt    uint64
		text       string
	}{
		{signatures: 1, outcome: SidecarProposalEffective, endedAt: 5, text: "took effect, at entry 5"},
		{signatures: 2, progress: &SidecarProposalProgress{Closed: ConfigProposalCompleted, ClosedAt: 6}, outcome: SidecarProposalEffective, endedAt: 6, text: "took effect, at entry 6"},
		{signatures: 2, progress: &SidecarProposalProgress{Missing: 1}, outcome: SidecarProposalLapsed, text: "without the signatures it needed"},
	} {
		world := newRevokeTestWorld(t)
		world.authority.edit(func() { world.authority.signatures[world.otherId] = test.signatures })
		plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		world.deltaApi.answers = []string{"lost"}
		if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatal(err)
		}
		world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
		if err := world.sidecar.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		before := len(world.events.of(SidecarEventApprovalPending))
		log := &ownProposalProgress{SidecarAuthority: world.authority, progress: test.progress, landedAt: 5}
		for range 2 {
			world.sidecar.settleOwnProposals(log, nil, true)
		}
		item, standing := ownProposalStanding(t, world.sidecar)
		if standing.Outcome != test.outcome || standing.EndedAt != test.endedAt || item.Position != 5 || !strings.Contains(standing.Text, test.text) {
			t.Errorf("%+v: %+v %+v", test, item, standing)
		}
		if events := world.events.of(SidecarEventApprovalPending)[before:]; len(events) != 1 {
			t.Errorf("%+v: told %d times", test, len(events))
		}
	}
}

// The answer to a change of the Owners and Admins was lost, and the network signed so much since that no state remembers
// whether it took it. The person is told to look, never that the roles are unchanged. A state that shows the act's own
// effect says how it stands all the same.
func TestAStatementTheLogMayHaveForgottenIsNotToldToHaveLapsed(t *testing.T) {
	for _, test := range []struct {
		signedType bridge.SignedType
		statement  func(world *revokeTestWorld) proto.Message
		forgotten  bool
		outcome    string
	}{
		{signedType: bridge.SignedType_SIGNED_ADMIN_SET, statement: func(*revokeTestWorld) proto.Message { return &protocol.AdminSet{} }, outcome: SidecarProposalLapsed},
		{signedType: bridge.SignedType_SIGNED_ADMIN_SET, statement: func(*revokeTestWorld) proto.Message { return &protocol.AdminSet{} }, forgotten: true, outcome: SidecarProposalClosed},
		{signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE, statement: func(world *revokeTestWorld) proto.Message {
			return &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes()}
		}, forgotten: true, outcome: SidecarProposalLapsed},
	} {
		world := newRevokeTestWorld(t)
		signedAt := world.clock.Now()
		statement, err := proto.Marshal(test.statement(world))
		if err != nil {
			t.Fatal(err)
		}
		item := world.sidecar.ownProposalItem(bytes.Repeat([]byte{1}, 32), test.signedType, statement, world.sidecar.statementNotAfterMs(), 0)
		item.ProposalId = ""
		if _, err := world.sidecar.openOwnProposal(item); err != nil {
			t.Fatal(err)
		}
		world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
		log := &ownProposalProgress{SidecarAuthority: world.authority}
		if test.forgotten {
			log.remembersFrom = signedAt.Add(time.Hour)
		}
		world.sidecar.settleOwnProposals(log, nil, true)
		if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != test.outcome || strings.Contains(standing.Text, "unchanged") != (standing.Outcome == SidecarProposalLapsed && test.signedType == bridge.SignedType_SIGNED_ADMIN_SET) {
			t.Errorf("%s, forgotten %t: %+v", test.signedType, test.forgotten, standing)
		}
	}
}

// A device that starts with a state in which its proposal completed says so at once and once, and one whose proposal
// still waits says nothing, whatever the device's clock shows.
func TestAnActThatEndedIsToldAtTheNextStart(t *testing.T) {
	for _, completed := range []bool{true, false} {
		world, _, carried := newOwnProposalWorld(t)
		world.apply(carried)
		world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
		before := len(world.events.of(SidecarEventApprovalPending))
		progress, want, told := &SidecarProposalProgress{Missing: 1}, SidecarProposalWaiting, 0
		if completed {
			progress, want, told = &SidecarProposalProgress{Closed: ConfigProposalCompleted, ClosedAt: 9}, SidecarProposalEffective, 1
		}
		for range 2 {
			world.sidecar.InstallAuthority(&ownProposalProgress{SidecarAuthority: world.authority, progress: progress})()
		}
		remove := world.sidecar.InstallAuthority(world.authority)
		if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != want {
			t.Errorf("completed %t: %+v", completed, standing)
		}
		remove()
		if events := world.events.of(SidecarEventApprovalPending)[before:]; len(events) != told {
			t.Errorf("completed %t: told %d times", completed, len(events))
		}
	}
}

// A Team whose person signs hundreds of such acts keeps the newest that ended, those that did not take effect before
// those that did, and no statement. What was taken away leaves the record once nothing can bring it back.
func TestTheActsThatEndedStayFew(t *testing.T) {
	world := newRevokeTestWorld(t)
	limit := world.sidecar.settings.Alarms.EndedProposalMaxCount
	open := func(index int, outcome string) Id {
		item := world.sidecar.ownProposalItem(bytes.Repeat([]byte{byte(index), byte(index >> 8)}, 16), bridge.SignedType_SIGNED_ADMIN_SET,
			bytes.Repeat([]byte{1}, 1024), world.sidecar.statementNotAfterMs(), 1)
		item.Proposal.Outcome = outcome
		if _, err := world.sidecar.openOwnProposal(item); err != nil {
			t.Fatal(err)
		}
		return item.ItemId
	}
	lapsed, waiting := open(1000, SidecarProposalLapsed), open(1001, "")
	for i := range 300 {
		open(i, SidecarProposalEffective)
	}
	listed := testPendingOfKind(t, world.sidecar, SidecarApprovalProposal)
	kept := map[Id]bool{}
	for _, item := range listed {
		kept[item.ApprovalId] = true
	}
	if len(listed) != limit+1 || !kept[lapsed] || !kept[waiting] {
		t.Fatalf("%d listed, the lapsed one %t, the waiting one %t", len(listed), kept[lapsed], kept[waiting])
	}
	world.clock.advance(world.sidecar.settings.StatementTimeout + time.Hour)
	world.apply(nil)
	world.apply(nil)
	open(1002, SidecarProposalEffective)
	record, err := world.sidecar.loadAlarmRecord()
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Items) > limit+2 {
		t.Fatalf("%d items are kept", len(record.Items))
	}
	for _, item := range record.Items {
		if item.Proposal.Outcome != "" && item.Proposal.Statement != nil {
			t.Fatalf("an ended act keeps its statement: %+v", item)
		}
	}
}
