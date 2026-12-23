//go:build !js && !ios_extension && !sidecar_http

// Three devices on one synthetic network. Use the signed policy, the
// real record verifier and the member's independent approval signature.
package sidecar

import (
	"bytes"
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
	verified, err := VerifyRecordEntry(self.auth, log.logId, signed, &RecordEntryArrival{StreamSidecarId: writer.sidecarId, PushPin: pin})
	if err != nil {
		t.Fatal(kind, err)
	}
	entry := &RecordReadEntry{LogId: log.logId, EntryId: id, Header: verified.Header, SignedBytes: verified.SignedBytes, State: RecordEntryLive, Leaf: verified.Header.LeafHash(), Body: body, Salt: salt, PushTimeMillis: self.now,
		Copies: []*RecordEntryCopy{{StreamSidecarId: writer.sidecarId, Version: header.Seq, AuthPin: pin, TimeMillis: self.now}}}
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
	answer := testSpendDecisionBody(action, id, member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, sponsor.sidecarId, self.auth.Pin(), request.Request.NotAfterMillis)
	digest := request.Sha256()
	answer.RequestSha256 = digest[:]
	signed := testSpendSignedBy(t, phone.sidecarId, phone.key, answer)
	self.add(phone, NewId(), RecordKindApprovalDecision, RecordSourceApprover, testConfigMarshal(t, signed), actionId[:])
	return id, actionId[:]
}

// Replay a complete sealed observation after a later settlement. A bad
// signature or missing historical entry must withhold the affected row,
// without falling back to a convenient earlier program version.
func TestProgramTemplateVaultSignedHistory(t *testing.T) {
	net := newTestEnclaveNet(t)
	sponsor := net.sponsorDevice
	phone := net.device("template approval", net.member)
	net.admitDevice(sponsor, phone, 0)
	vault := NewId()
	net.mustPost(sponsor, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	runner := net.incarnation("template check runner")
	net.mustPost(sponsor, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(runner, net.member, NewId()))
	state := net.log.State()
	at := time.UnixMilli(state.TimeMs())
	auth := newConfigRecordAuth(state, at)
	log := &recordReadLog{logId: vault, complete: true, pins: &recordPins{writerHeads: map[Id]RecordChainHead{}}, writerChains: map[Id]*recordReadChain{}, leafEntries: map[[sha256.Size]byte]*RecordReadEntry{}}
	fixture := &testTemplateLog{t: t, auth: auth, log: log, now: at.UnixMilli()}
	version, health := testTemplateHealthVersion(t)
	settings := DefaultProgramSettings()
	program := version.Program
	selected := program.Template.Selection
	body, err := programBodyOf(program, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	installed := fixture.add(sponsor, version.EntryId, RecordKindProgram, RecordSourceApprover, testConfigMarshal(t, body), nil)
	digest, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	approval := testStandingApproval()
	approval.Template = program.templateApproval()
	approval.Scope = ProgramStandingScope{}
	approval.Schedule.Name = program.Name
	approval.Schedule.ProgramEntryId = version.EntryId
	approval.Schedule.ProgramId = program.Id
	approval.Schedule.ScheduleId = selected.ScheduleId
	approval.Schedule.RunnerSidecarId = runner.sidecarId
	approval.Schedule.ManifestSha256 = digest
	approval.Schedule.Trigger = selected.Schedule
	approval.Schedule.Zone = selected.Zone
	approval.Tools = programStandingSortedSet(program.Agents[0].Spec.Tools)
	approval.Agents = []*ProgramStandingAgent{{Name: program.Agents[0].Spec.Name, Model: selected.Model, Label: "A1"}}
	approvalId, action := fixture.approve(net.member, sponsor, phone, approval)
	schedule := &protocol.ProgramScheduleBody{ProgramId: program.Id.Bytes(), ScheduleId: selected.ScheduleId.Bytes(), ManifestSha256: digest[:], ApprovalId: approvalId.Bytes(), State: programScheduleStateActive, RunnerSidecarId: runner.sidecarId.Bytes(), Trigger: selected.Schedule, Zone: selected.Zone, CatchUpMinutes: 30, PauseLimitMinutes: 60}
	active := fixture.add(sponsor, NewId(), RecordKindProgramSchedule, RecordSourceApprover, testConfigMarshal(t, schedule), action)
	run := NewId()
	schedule.Replaces = active.EntryId.Bytes()
	schedule.LastTimeMillis = fixture.now
	schedule.LastOutcome = ProgramScheduleRunning
	schedule.LastRunId = run.Bytes()
	claim := fixture.add(runner, NewId(), RecordKindProgramSchedule, RecordSourceObserved, testConfigMarshal(t, schedule), nil)
	heads, err := templateHealthHeads(log, log.pins, auth)
	if err != nil {
		t.Fatal(err)
	}
	proof := &templateHealthOrigin{Heads: heads, ScheduleId: selected.ScheduleId, ActivationId: active.EntryId, ApprovalId: approvalId, ClaimId: claim.EntryId, RunId: run}
	health.Observed = proof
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
	body, err = programBodyOf(program, &version.EntryId, settings)
	if err != nil {
		t.Fatal(err)
	}
	body.TemplateHealthJson, err = health.encode(program.Template, settings.TemplateMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	observed := fixture.add(runner, NewId(), RecordKindProgram, RecordSourceObserved, testConfigMarshal(t, body), nil, &protocol.ContentRef{RepoId: vault.Bytes(), ObjectId: installed.EntryId.Bytes(), Commitment: installed.Header.Header.GetBodyCommitment()})
	schedule.Replaces = claim.EntryId.Bytes()
	schedule.LastOutcome = ProgramScheduleCompleted
	settled := fixture.add(runner, NewId(), RecordKindProgramSchedule, RecordSourceObserved, testConfigMarshal(t, schedule), nil)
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
	before := store.programHistoryEntry(installed, false)
	next := store.programHistoryEntry(observed, false)
	if before == nil || next == nil {
		t.Fatal("stored definitions")
	}
	history := programHistory{entries: map[Id]*programHistoryEntry{installed.EntryId: before, observed.EntryId: next}}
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
