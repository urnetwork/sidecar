//go:build !js && !ios_extension && !sidecar_http

// Three devices on one synthetic network. Use the signed policy, the
// real record verifier and the member's independent approval signature.
package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"maps"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The fixture controls only transport and private storage. Each device
// signs the actual committed bytes on its own verified stream.
type testTemplateLog struct {
	t    *testing.T
	log  *recordReadLog
	auth RecordAuthView
	now  int64
}

// Append to one stream. Supplying a copied or edited header instead of
// the signed stored bytes would skip exactly the admission under test.
func (self *testTemplateLog) add(writer testConfigDevice, id Id, kind RecordKind, source RecordSource, body, action []byte, refs ...*protocol.ContentRef) *RecordReadEntry {
	self.t.Helper()
	return self.addIn(writer, writer, id, kind, source, body, action, refs...)
}

// add in the stream of another device, which took the writer's deposit in.
func (self *testTemplateLog) addIn(stream, writer testConfigDevice, id Id, kind RecordKind, source RecordSource, body, action []byte, refs ...*protocol.ContentRef) *RecordReadEntry {
	t := self.t
	t.Helper()
	log := self.log
	salt := bytes.Repeat([]byte{byte(len(log.ordered) + 1)}, RecordSaltByteCount)
	commitment, err := RecordBodyCommitment(salt, body)
	if err != nil {
		t.Fatal(err)
	}
	head := log.pins.writerHeads[writer.sidecarId]
	pin := self.auth.Pin()
	header := &protocol.RecordHeader{LogId: log.logId.Bytes(), EntryId: id.Bytes(), Kind: uint32(kind), Source: uint32(source), WriterSidecarId: writer.sidecarId.Bytes(), Seq: head.Seq + 1, PrevSha256: head.Leaf[:], TimeMillis: self.now, BodyCommitment: commitment[:], PolicyVersion: pin.GetVersion(), ActionId: action, Content: refs}
	raw := testConfigMarshal(t, header)
	signed := testConfigMarshal(t, &bridge.Signed{Body: raw, SignerId: writer.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_RECORD_HEADER), Signature: writer.signingKey().Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, raw)})
	verified, err := VerifyRecordEntry(self.auth, log.logId, signed, &RecordEntryArrival{StreamSidecarId: stream.sidecarId, PushPin: pin})
	if err != nil {
		t.Fatal(kind, err)
	}
	entry := &RecordReadEntry{LogId: log.logId, EntryId: id, Header: verified.Header, SignedBytes: verified.SignedBytes, State: RecordEntryLive, Leaf: verified.Header.LeafHash(), Body: body, Salt: salt, PushTimeMillis: self.now,
		Copies: []*RecordEntryCopy{{StreamSidecarId: stream.sidecarId, Version: header.Seq, AuthPin: pin, TimeMillis: self.now}}}
	chain := log.writerChains[writer.sidecarId]
	if chain == nil {
		chain = newRecordReadChain()
		log.writerChains[writer.sidecarId] = chain
	}
	chain.seqLeafs[header.Seq] = entry.Leaf
	chain.head = header.Seq
	log.pins.writerHeads[writer.sidecarId] = RecordChainHead{Seq: header.Seq, Leaf: entry.Leaf}
	log.leafEntries[entry.Leaf] = entry
	log.ordered = append(log.ordered, entry)
	self.now++
	return entry
}

// Build a real stored request and decision. Neither the requester's
// signed header nor the runner's claim can replace the phone's signature.
func (self *testTemplateLog) approve(member Id, sponsor, phone testConfigDevice, approval *ProgramStandingApproval) (Id, []byte) {
	self.t.Helper()
	request := self.ask(member, sponsor, approval)
	self.decide(request, member, phone, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	return request.ApprovalId(), request.Request.GetActionId()
}

// The request alone, in the sponsor's stream.
func (self *testTemplateLog) ask(member Id, sponsor testConfigDevice, approval *ProgramStandingApproval) *StoredApprovalRequest {
	t := self.t
	t.Helper()
	action, err := NewProgramScheduleAction(approval, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := NewId()
	actionId := action.ActionId(id)
	payload := action.PayloadSha256()
	request, err := ParseStoredApprovalRequest(testConfigMarshal(t, &protocol.ApprovalRequest{
		ApprovalId: id.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payload[:], Summary: programStandingTitle(approval), Risk: uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL),
		RequesterSidecarId: sponsor.sidecarId.Bytes(), Approvers: [][]byte{member.Bytes()}, NotAfterMillis: self.now + testConfigHourMs, Version: 1}))
	if err != nil {
		t.Fatal(err)
	}
	self.add(sponsor, NewId(), RecordKindApproval, RecordSourceApprover, request.Bytes, actionId[:])
	return request
}

// One device's answer to the request in its own stream.
func (self *testTemplateLog) decide(request *StoredApprovalRequest, member Id, device testConfigDevice, verdict protocol.ApprovalVerdict) *RecordReadEntry {
	t := self.t
	t.Helper()
	answer := testSpendDecisionBody(request.Action, request.ApprovalId(), member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, recordIdOf(request.Request.GetRequesterSidecarId()), self.auth.Pin(), request.Request.NotAfterMillis)
	answer.Decision = uint32(verdict)
	digest := request.Sha256()
	answer.RequestSha256 = digest[:]
	signed := testSpendSignedBy(t, device.sidecarId, device.key, answer)
	return self.add(device, NewId(), RecordKindApprovalDecision, RecordSourceApprover, testConfigMarshal(t, signed), request.Request.GetActionId())
}

// A second request under the same id in writer's stream, before every other entry of the log.
func (self *testTemplateLog) askAgain(request *StoredApprovalRequest, writer testConfigDevice) *RecordReadEntry {
	t := self.t
	t.Helper()
	again := proto.Clone(request.Request).(*protocol.ApprovalRequest)
	again.RequesterSidecarId = writer.sidecarId.Bytes()
	entry := self.add(writer, NewId(), RecordKindApproval, RecordSourceApprover, testConfigMarshal(t, again), again.GetActionId())
	self.log.ordered = append([]*RecordReadEntry{entry}, self.log.ordered[:len(self.log.ordered)-1]...)
	return entry
}

// A cancel of the request in writer's stream, in signer's name and by key, which need not be signer's own.
func (self *testTemplateLog) cancel(request *StoredApprovalRequest, writer testConfigDevice, signer Id, key ed25519.PrivateKey) *RecordReadEntry {
	t := self.t
	t.Helper()
	id := request.ApprovalId()
	body := testConfigMarshal(t, &protocol.ApprovalCancel{ApprovalId: id[:]})
	signed := testConfigMarshal(t, &bridge.Signed{Body: body, SignerId: signer.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
		Signature: testRecordSigningKey(key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, body)})
	return self.add(writer, NewId(), RecordKindApprovalCancel, RecordSourceApprover, signed, request.Request.GetActionId())
}

// One template's installation, approval and run in a member's vault, in the order the product writes them.
type testTemplateHistory struct {
	*testTemplateLog
	net                    *testEnclaveNet
	sponsor, phone, runner testConfigDevice
	depositor              testConfigDevice
	vault                  Id
	at                     time.Time
	settings               *ProgramSettings
	version                *ProgramVersion
	health                 *templateHealthRecord
	terms                  *ProgramStandingApproval
	schedule               *protocol.ProgramScheduleBody
	proof                  *templateHealthOrigin
	installed, active      *RecordReadEntry
	claim                  *RecordReadEntry
	observed, settled      *RecordReadEntry
}

// The installed program, and the terms its member is asked to approve. extra devices of the member's are admitted first.
func newTestTemplateHistory(t *testing.T, extra ...string) *testTemplateHistory {
	t.Helper()
	net := newTestEnclaveNet(t)
	self := &testTemplateHistory{net: net, sponsor: net.sponsorDevice, phone: net.device("template approval", net.member), runner: net.incarnation("template check runner"), vault: NewId(), settings: DefaultProgramSettings()}
	net.admitDevice(self.sponsor, self.phone, 0)
	for _, label := range extra {
		net.admitDevice(self.sponsor, net.device(label, net.member), 0)
	}
	net.mustPost(self.sponsor, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: self.vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	net.mustPost(self.sponsor, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(self.runner, net.member, NewId()))
	// a server of the member's, which reads no vault and deposits in this one
	tag := testConfigId("template depositor tag")
	net.withTagOwner(tag, net.member)
	self.depositor = net.incarnation("template depositor")
	net.mustPost(self.sponsor, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(self.depositor, []Id{tag}, false, net.timeMs+testConfigHourMs, 0))
	state := net.log.State()
	self.at = time.UnixMilli(state.TimeMs())
	log := &recordReadLog{logId: self.vault, complete: true, pins: &recordPins{writerHeads: map[Id]RecordChainHead{}}, writerChains: map[Id]*recordReadChain{}, leafEntries: map[[sha256.Size]byte]*RecordReadEntry{}}
	self.testTemplateLog = &testTemplateLog{t: t, auth: newConfigRecordAuth(state, self.at), log: log, now: self.at.UnixMilli()}
	self.version, self.health = testTemplateHealthVersion(t)
	program := self.version.Program
	selected := program.Template.Selection
	body, err := programBodyOf(program, nil, self.settings)
	if err != nil {
		t.Fatal(err)
	}
	self.installed = self.add(self.sponsor, self.version.EntryId, RecordKindProgram, RecordSourceApprover, testConfigMarshal(t, body), nil)
	digest, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	self.terms = testStandingApproval()
	self.terms.Template = program.templateApproval()
	self.terms.Scope = ProgramStandingScope{}
	self.terms.Schedule.Name = program.Name
	self.terms.Schedule.ProgramEntryId = self.version.EntryId
	self.terms.Schedule.ProgramId = program.Id
	self.terms.Schedule.ScheduleId = selected.ScheduleId
	self.terms.Schedule.RunnerSidecarId = self.runner.sidecarId
	self.terms.Schedule.ManifestSha256 = digest
	self.terms.Schedule.Trigger = selected.Schedule
	self.terms.Schedule.Zone = selected.Zone
	self.terms.Tools = programStandingSortedSet(program.Agents[0].Spec.Tools)
	self.terms.Agents = []*ProgramStandingAgent{{Name: program.Agents[0].Spec.Name, Model: selected.Model, Label: "A1"}}
	return self
}

// The schedule made active under the approval, and the runner's claim of its first run.
func (self *testTemplateHistory) run(approvalId Id, action []byte) {
	t := self.t
	t.Helper()
	program := self.version.Program
	selected := program.Template.Selection
	self.schedule = &protocol.ProgramScheduleBody{ProgramId: program.Id.Bytes(), ScheduleId: selected.ScheduleId.Bytes(), ManifestSha256: bytes.Clone(self.terms.Schedule.ManifestSha256[:]), ApprovalId: approvalId.Bytes(), State: programScheduleStateActive, RunnerSidecarId: self.runner.sidecarId.Bytes(), Trigger: selected.Schedule, Zone: selected.Zone, CatchUpMinutes: 30, PauseLimitMinutes: 60}
	self.active = self.add(self.sponsor, NewId(), RecordKindProgramSchedule, RecordSourceApprover, testConfigMarshal(t, self.schedule), action)
	run := NewId()
	self.schedule.Replaces = self.active.EntryId.Bytes()
	self.schedule.LastTimeMillis = self.now
	self.schedule.LastOutcome = ProgramScheduleRunning
	self.schedule.LastRunId = run.Bytes()
	self.claim = self.add(self.runner, NewId(), RecordKindProgramSchedule, RecordSourceObserved, testConfigMarshal(t, self.schedule), nil)
	heads, err := templateHealthHeads(self.log, self.log.pins, self.auth)
	if err != nil {
		t.Fatal(err)
	}
	self.proof = &templateHealthOrigin{Heads: heads, ScheduleId: selected.ScheduleId, ActivationId: self.active.EntryId, ApprovalId: approvalId, ClaimId: self.claim.EntryId, RunId: run}
	self.health.Observed = self.proof
}

// The runner's observation of that run, and the run's end.
func (self *testTemplateHistory) observe() {
	t := self.t
	t.Helper()
	program := self.version.Program
	body, err := programBodyOf(program, &self.version.EntryId, self.settings)
	if err != nil {
		t.Fatal(err)
	}
	body.TemplateHealthJson, err = self.health.encode(program.Template, self.settings.TemplateMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	self.observed = self.add(self.runner, NewId(), RecordKindProgram, RecordSourceObserved, testConfigMarshal(t, body), nil, &protocol.ContentRef{RepoId: self.vault.Bytes(), ObjectId: self.installed.EntryId.Bytes(), Commitment: self.installed.Header.Header.GetBodyCommitment()})
	self.schedule.Replaces = self.claim.EntryId.Bytes()
	self.schedule.LastOutcome = ProgramScheduleCompleted
	self.settled = self.add(self.runner, NewId(), RecordKindProgramSchedule, RecordSourceObserved, testConfigMarshal(t, self.schedule), nil)
}

// The server's request for another approval, which the sponsor's device took in.
func (self *testTemplateHistory) deposit() {
	self.t.Helper()
	id := NewId()
	body := testConfigMarshal(self.t, &protocol.ApprovalRequest{ApprovalId: id.Bytes()})
	action := ApprovalActionId(id, body)
	self.addIn(self.sponsor, self.depositor, NewId(), RecordKindApproval, RecordSourceObserved, body, action[:])
}

// The two definitions as the store reads them.
func (self *testTemplateHistory) history() programHistory {
	self.t.Helper()
	store := &ProgramStore{settings: *self.settings}
	before, next := store.programHistoryEntry(self.installed, false), store.programHistoryEntry(self.observed, false)
	if before == nil || next == nil {
		self.t.Fatal("stored definitions")
	}
	return programHistory{entries: map[Id]*programHistoryEntry{self.installed.EntryId: before, self.observed.EntryId: next}}
}

// Replay a complete sealed observation after a later settlement. A bad
// signature or missing historical entry must withhold the affected row,
// without falling back to a convenient earlier program version.
func TestProgramTemplateVaultSignedHistory(t *testing.T) {
	fixture := newTestTemplateHistory(t)
	net, sponsor, phone, runner, vault, at, settings := fixture.net, fixture.sponsor, fixture.phone, fixture.runner, fixture.vault, fixture.at, fixture.settings
	auth, log, program := fixture.auth, fixture.log, fixture.version.Program
	fixture.run(fixture.approve(net.member, sponsor, phone, fixture.terms))
	schedule, proof, claim := fixture.schedule, fixture.proof, fixture.claim
	// an observation waits for its own claim, or another schedule's entry, to reach the vault, and for a view that moved
	claimed := log.pins.writerHeads[runner.sidecarId]
	for name, row := range map[string]struct {
		write *templateHealthWrite
		moved bool
	}{
		"published": {write: &templateHealthWrite{head: claimed, revision: log.searchRevision}, moved: false},
		"signed but unpublished": {write: &templateHealthWrite{head: RecordChainHead{Seq: claimed.Seq + 1, Leaf: sha256.Sum256([]byte("another schedule's claim"))},
			revision: log.searchRevision}, moved: true},
		"read before another entry": {write: &templateHealthWrite{head: claimed, revision: log.searchRevision + 1}, moved: true},
	} {
		if moved := row.write.moved(log, runner.sidecarId); moved != row.moved {
			t.Fatal(name, "moved", moved)
		}
	}
	log.complete = false
	if write := (&templateHealthWrite{head: claimed, revision: log.searchRevision}); !write.moved(log, runner.sidecarId) {
		t.Fatal("another sync that was cut off after the whole read ends the write")
	}
	log.complete = true
	fixture.observe()
	observed, settled := fixture.observed, fixture.settled
	prefix, err := proof.prefix(log, log.pins, templateHealthPosition{writer: runner.sidecarId, sequence: observed.Header.Header.GetSeq()})
	if err != nil {
		t.Fatal("prefix", err)
	}
	head, activation, err := proof.running(&prefix.schedule, runner.sidecarId)
	if err != nil {
		t.Fatal("running", err)
	}
	if _, err := prefix.approval(auth, net.member, at, activation, head); err != nil {
		t.Fatal("decision", err)
	}
	store := &ProgramStore{settings: *settings}
	history := fixture.history()
	next := history.entries[observed.EntryId]
	history.verifyHealth(log, log.pins, auth, settings)
	if history.unavailable[program.Id] || !history.currentHealthVersion(next) {
		t.Fatal("lost signed historical observation")
	}
	// the sponsor's own device changes the schedule once the run is over, as an update does
	schedule.Replaces = settled.EntryId.Bytes()
	schedule.State = programScheduleStateOff
	fixture.add(sponsor, NewId(), RecordKindProgramSchedule, RecordSourceApprover, testConfigMarshal(t, schedule), nil)
	history.verifyHealth(log, log.pins, auth, settings)
	if history.unavailable[program.Id] {
		t.Fatal("a later change of the schedule erased the observation")
	}
	original := prefix.decision.Body
	forged := &bridge.Signed{}
	if err := proto.Unmarshal(original, forged); err != nil {
		t.Fatal(err)
	}
	forged.Signature[0] ^= 1
	prefix.decision.Body = testConfigMarshal(t, forged)
	history.verifyHealth(log, log.pins, auth, settings)
	if !history.unavailable[program.Id] {
		t.Fatal("admitted altered decision")
	}
	history.unavailable = nil
	prefix.decision.Body = original
	claim.State = RecordEntryForked
	history.verifyHealth(log, log.pins, auth, settings)
	if !history.unavailable[program.Id] {
		t.Fatal("admitted disputed claim")
	}
	claim.State = RecordEntryLive

	// a read of a log that did not change relies on the replay before it, and any other read replays
	store.record = &SidecarRecord{reader: &RecordReader{logs: map[Id]*recordReadLog{vault: log}}, writer: &recordWriter{authFunc: func() RecordAuthView { return auth }}}
	held := func() bool {
		history, complete, err := store.readProgramHistory(t.Context(), vault, nil, nil)
		if err != nil || !complete || history.entries[observed.EntryId] == nil {
			t.Fatal("read", complete, err)
		}
		return !history.unavailable[program.Id]
	}
	if !held() {
		t.Fatal("lost the observation on a read of the log")
	}
	prefix.decision.Body = testConfigMarshal(t, forged)
	if !held() {
		t.Fatal("replayed an unchanged log")
	}
	writerHead := log.pins.writerHeads[runner.sidecarId]
	log.pins.writerHeads[runner.sidecarId] = RecordChainHead{Seq: writerHead.Seq + 1, Leaf: sha256.Sum256([]byte("an entry not read yet"))}
	if held() {
		t.Fatal("relied on a replay past a newer pinned head")
	}
	log.pins.writerHeads[runner.sidecarId] = writerHead
	earlier := auth
	net.admitDevice(sponsor, net.device("a later device", net.member), 0)
	auth = newConfigRecordAuth(net.log.State(), at)
	if held() {
		t.Fatal("relied on a replay under another state")
	}
	auth = earlier
	log.searchChangedWithLock()
	if held() {
		t.Fatal("relied on a replay of another revision")
	}
	prefix.decision.Body = original
	if !held() {
		t.Fatal("kept a refusal after the log was whole again")
	}

	// an island's reader keeps the heads of the vault's other writers in rows, and all of the above holds there too
	_, island, session := testPinSession(t, vault)
	island.logs[vault] = log
	store.record.reader = island
	whole := log.pins
	index := func(pins *recordPins) {
		candidate, err := session.build(t.Context(), island.sidecarId, recordMapPinSource(pins))
		if err != nil {
			t.Fatal(err)
		}
		session.keep(candidate.index.rows)
		log.pinIndex, log.pins = candidate.index, candidate.summary
	}
	index(whole)
	if len(whole.writerHeads) < 2 || len(log.pins.writerHeads) != 0 {
		t.Fatal("the island's index holds no other writer's head")
	}
	if programDefinitionChainsComplete(log, log.pins) {
		t.Fatal("this device's own head alone proved every writer's chain")
	}
	log.searchChangedWithLock()
	proves := func(scheduled bool) {
		t.Helper()
		view := &programDefinitionView{}
		if _, _, err := store.readProgramHistory(t.Context(), vault, nil, view); err != nil || (view.log != nil) != scheduled {
			t.Fatal("definition view", view.log != nil, err)
		}
		if err := island.viewPinned(t.Context(), vault, func(log *recordReadLog, pins *recordPins) {
			if complete := programScheduleChainsComplete(log, pins, island.sidecarId, &programJournal{}); complete != scheduled {
				t.Fatal("schedule chains complete", complete)
			}
			if _, err := templateHealthHeads(log, pins, auth); (err == nil) != scheduled {
				t.Fatal("template heads", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	proves(true)
	if !held() {
		t.Fatal("lost the observation on an island")
	}
	prefix.decision.Body = testConfigMarshal(t, forged)
	if !held() {
		t.Fatal("replayed an unchanged log on an island")
	}
	prefix.decision.Body = original
	for name, head := range map[string]RecordChainHead{
		"past what was read": {Seq: writerHead.Seq + 1, Leaf: sha256.Sum256([]byte("an entry not read yet"))},
		"of another chain":   {Seq: writerHead.Seq, Leaf: sha256.Sum256([]byte("an entry the writer forked"))},
	} {
		pinned := maps.Clone(whole.writerHeads)
		pinned[runner.sidecarId] = head
		index(&recordPins{writerHeads: pinned})
		if held() {
			t.Fatal("relied on a replay under a pinned head", name)
		}
		proves(false)
	}
	index(whole)
	if proves(true); !held() {
		t.Fatal("kept an island's refusal after its log was whole again")
	}
}

// The history a run's observation rests on is lost to the answers that end its schedule alone: a cancel or an earlier
// denial of the member's own device. What was filed in that device's name, a second device's answer beside the first's,
// another request under the same id and a cancel given once the run was over leave the program as it was.
func TestProgramTemplateVaultAnswers(t *testing.T) {
	const label = "template second phone"
	approve, deny := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY
	type filing func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice)
	for _, row := range []struct {
		name string
		// What is filed before the phone approves, after it and once the run is over.
		before, beside, later filing
		lost                  bool
	}{
		{name: "nothing beside the approval"},
		{name: "a cancel in the phone's name", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.cancel(request, second, self.phone.sidecarId, second.key)
		}},
		{name: "an enclave's cancel", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.cancel(request, second, self.runner.sidecarId, self.runner.key)
		}},
		{name: "a deposited cancel in the phone's name", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.cancel(request, second, self.phone.sidecarId, second.key).Copies[0].StreamSidecarId = self.sponsor.sidecarId
		}},
		{name: "the phone's own cancel, deposited", lost: true, beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.cancel(request, second, self.phone.sidecarId, self.phone.key).Copies[0].StreamSidecarId = self.sponsor.sidecarId
		}},
		{name: "the phone's cancel", lost: true, beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.cancel(request, self.phone, self.phone.sidecarId, self.phone.key)
		}},
		{name: "the second phone's cancel", lost: true, beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.cancel(request, second, second.sidecarId, second.key)
		}},
		{name: "the phone's cancel after the run", later: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.cancel(request, self.phone, self.phone.sidecarId, self.phone.key)
		}},
		{name: "the second phone's approval", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.decide(request, self.net.member, second, approve)
		}},
		{name: "the second phone's later denial", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.decide(request, self.net.member, second, deny)
		}},
		{name: "a server's request for another approval", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.deposit()
		}},
		{name: "a server's first request after the run", later: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.deposit()
		}},
		{name: "a deposited request under the same id", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.askAgain(request, second).Copies[0].StreamSidecarId = self.sponsor.sidecarId
		}},
		{name: "the second phone's request under the same id", beside: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.askAgain(request, second)
		}},
		{name: "a request under the same id after the run", later: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.askAgain(request, second)
		}},
		{name: "the second phone's earlier denial", lost: true, before: func(self *testTemplateHistory, request *StoredApprovalRequest, second testConfigDevice) {
			self.decide(request, self.net.member, second, deny)
		}},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			fixture := newTestTemplateHistory(t, label)
			second := fixture.net.device(label, fixture.net.member)
			request := fixture.ask(fixture.net.member, fixture.sponsor, fixture.terms)
			file := func(act filing) {
				if act != nil {
					act(fixture, request, second)
				}
			}
			file(row.before)
			fixture.decide(request, fixture.net.member, fixture.phone, approve)
			file(row.beside)
			fixture.run(request.ApprovalId(), request.Request.GetActionId())
			fixture.observe()
			file(row.later)
			history := fixture.history()
			history.verifyHealth(fixture.log, fixture.log.pins, fixture.auth, fixture.settings)
			if lost := history.unavailable[fixture.version.Program.Id]; lost != row.lost {
				t.Fatalf("the program's history is lost: %t, want %t", lost, row.lost)
			}
		}()
	}
}

// A template's run keeps its program's history by each kind of yes that approves a schedule, and by no other
// (testScheduleYeses): an unlock on the asking computer starts the run, so what the run observed rests on it as well. A
// key that is revoked once the run is over takes nothing away.
func TestProgramTemplateVaultByEachKindOfYes(t *testing.T) {
	for _, yes := range testScheduleYeses(t) {
		fixture, give, revoke := yes.history(t)
		request := fixture.ask(fixture.net.member, fixture.sponsor, fixture.terms)
		give(request)
		fixture.run(request.ApprovalId(), request.Request.GetActionId())
		fixture.observe()
		revoke()
		history := fixture.history()
		history.verifyHealth(fixture.log, fixture.log.pins, fixture.auth, fixture.settings)
		if lost := history.unavailable[fixture.version.Program.Id]; lost == yes.counts {
			t.Errorf("%q: the program's history is lost: %t", yes.name, lost)
		}
	}
}

// An unlock's yes under a network's policy, whose rows at the observation say whether it counted. The policy that a device
// has compiled is today's, so the replay reads none, and a policy that names no list takes the yes as no policy does.
func TestProgramTemplateVaultUnlockFollowsThePolicyOfItsTime(t *testing.T) {
	device, presence, harness := uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS)
	unlock := uint32(ApprovalChannelUnlock)
	for _, row := range []struct {
		name string
		// The default list's rows during the run, and after it where they change.
		during, after []uint32
		lost          bool
	}{
		{name: "a policy that names no list", during: []uint32{device, presence, harness}},
		{name: "a policy that names unlock", during: []uint32{device, unlock}},
		{name: "a policy that leaves unlock out", during: []uint32{device}, lost: true},
		{name: "a policy that leaves unlock out later", during: []uint32{device, presence, harness}, after: []uint32{device}},
		{name: "a policy that names unlock later", during: []uint32{device}, after: []uint32{device, unlock}, lost: true},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			yes := &testScheduleYes{name: row.name, channel: ApprovalChannelUnlock, signer: func(fixture *testTemplateHistory) testConfigDevice { return fixture.sponsor }}
			fixture, give, _ := yes.history(t)
			policy := func(evidence []uint32) {
				fixture.net.withAclRows(func(rows *protocol.AclRows) { rows.HasDocument, rows.EvidenceDefault = true, evidence })
				fixture.auth = newConfigRecordAuth(fixture.net.log.State(), fixture.at)
			}
			policy(row.during)
			request := fixture.ask(fixture.net.member, fixture.sponsor, fixture.terms)
			give(request)
			fixture.run(request.ApprovalId(), request.Request.GetActionId())
			fixture.observe()
			if row.after != nil {
				policy(row.after)
			}
			history := fixture.history()
			history.verifyHealth(fixture.log, fixture.log.pins, fixture.auth, fixture.settings)
			if lost := history.unavailable[fixture.version.Program.Id]; lost != row.lost {
				t.Fatalf("the program's history is lost: %t, want %t", lost, row.lost)
			}
		}()
	}
}

// A fresh run id and unchanged due clock alone cannot prove a personal
// request, including before a schedule has ever run.
func TestProgramTemplateVaultManualNoProof(t *testing.T) {
	for _, millis := range []int64{0, 200} {
		_, base, claim, _ := testProgramRunnerChain()
		base.body.LastTimeMillis = millis
		claim.body.LastTimeMillis = millis
		proof := &templateHealthOrigin{ScheduleId: recordIdOf(base.body.GetScheduleId()), ActivationId: base.entryId, ApprovalId: recordIdOf(base.body.GetApprovalId()),
			ClaimId: claim.entryId, RunId: recordIdOf(claim.body.GetLastRunId()), Heads: []templateHealthHead{{WriterId: claim.writer, Sequence: 1, Leaf: ProgramSha256{1}}}}
		catalog := &programScheduleCatalog{complete: true, versions: []*programScheduleVersion{claim, base}}
		if _, _, err := proof.running(catalog, claim.writer); err == nil {
			t.Fatal("accepted a running claim without a proved personal request")
		}
	}
}
