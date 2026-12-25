//go:build !ios_extension && !sidecar_http

// Keep the historical proof separate from current authority. Synthetic
// chains exercise exact heads, stream order, closure and missing members.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A signed position on the runner stream does not order another device's
// version, even with a much larger sequence number or later clock.
func TestProgramTemplateVaultHeads(t *testing.T) {
	runner, member := Id{1}, Id{2}
	first, second := sha256.Sum256([]byte("runner")), sha256.Sum256([]byte("member"))
	proof := &templateHealthOrigin{
		ScheduleId: NewId(), ActivationId: NewId(), ApprovalId: NewId(), ClaimId: NewId(), RunId: NewId(),
		Heads: []templateHealthHead{{WriterId: runner, Sequence: 1, Leaf: first}, {WriterId: member, Sequence: 41, Leaf: second}},
	}
	writers := map[Id]bool{runner: true, member: true}
	log := &recordReadLog{writerChains: map[Id]*recordReadChain{runner: newRecordReadChain(), member: newRecordReadChain()}}
	log.writerChains[runner].head = 2
	log.writerChains[runner].seqLeafs[1] = first
	log.writerChains[member].head = 41
	log.writerChains[member].seqLeafs[41] = second
	entry := &RecordReadEntry{Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
		WriterSidecarId: runner.Bytes(), Seq: 2, PrevSha256: first[:],
	}}}
	if !proof.valid() || !proof.provesHeads(log, writers, entry) {
		t.Fatal("rejected verified prefix")
	}
	at := templateHealthPosition{writer: runner, sequence: 2}
	earlier := templateHealthPosition{writer: member, sequence: 41}
	if earlier.before(at) || at.before(earlier) || !proof.contains(earlier) || proof.contains(at) {
		t.Fatal("invented cross-device order")
	}
	for name, change := range map[string]func([]templateHealthHead) []templateHealthHead{
		"missing writer": func(rows []templateHealthHead) []templateHealthHead { return rows[:1] },
		"duplicate":      func(rows []templateHealthHead) []templateHealthHead { rows[1] = rows[0]; return rows },
		"reordered":      func(rows []templateHealthHead) []templateHealthHead { slices.Reverse(rows); return rows },
		"forged head":    func(rows []templateHealthHead) []templateHealthHead { rows[1].Leaf[0] ^= 1; return rows },
		"later head":     func(rows []templateHealthHead) []templateHealthHead { rows[1].Sequence++; return rows },
		"missing runner": func(rows []templateHealthHead) []templateHealthHead { return rows[1:] },
	} {
		altered := *proof
		altered.Heads = change(slices.Clone(proof.Heads))
		if altered.provesHeads(log, writers, entry) {
			t.Errorf("accepted %s", name)
		}
	}
	// a sidecar that only deposits has a chain from its first entry on, which can follow the observation
	for _, streams := range []bool{false, true} {
		joined := map[Id]bool{runner: true, member: true, {3}: streams}
		if proof.provesHeads(log, joined, entry) == streams {
			t.Errorf("a writer the observation doesn't name, with a stream of its own %t, decides the proof", streams)
		}
	}
	entry.Header.Header.Seq = 3
	if proof.provesHeads(log, writers, entry) {
		t.Fatal("accepted an intervening runner entry")
	}
	entry.Header.Header.Seq = 2
	log.writerChains[member].forkedLeafs[second] = true
	if proof.provesHeads(log, writers, entry) {
		t.Fatal("accepted a disputed member head")
	}
}

// Only the exact linked claim may be observed. A later closure marks
// current work complete but cannot rewrite the original verified prefix.
func TestProgramTemplateVaultClaim(t *testing.T) {
	catalog, base, claim, done := testProgramRunnerChain()
	proof := &templateHealthOrigin{
		ScheduleId: recordIdOf(base.body.GetScheduleId()), ActivationId: base.entryId, ApprovalId: recordIdOf(base.body.GetApprovalId()),
		ClaimId: claim.entryId, RunId: recordIdOf(claim.body.GetLastRunId()),
		Heads: []templateHealthHead{{WriterId: claim.writer, Sequence: 1, Leaf: ProgramSha256{1}}},
	}
	original := &programScheduleCatalog{complete: true, versions: []*programScheduleVersion{claim, base}}
	if _, _, err := proof.running(catalog, claim.writer); err == nil {
		t.Fatal("accepted a completed run")
	}
	if _, _, err := proof.running(original, claim.writer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := proof.running(original, NewId()); err == nil {
		t.Fatal("accepted another runner")
	}
	for _, id := range []*Id{&proof.ActivationId, &proof.RunId, &proof.ClaimId, &proof.ApprovalId, &proof.ScheduleId} {
		originalId := *id
		*id = NewId()
		if _, _, err := proof.running(original, claim.writer); err == nil {
			t.Fatal("accepted a substituted reference")
		}
		*id = originalId
	}
	done.body.LastOutcome = ProgramScheduleStopped
	if _, _, err := proof.running(catalog, claim.writer); err == nil {
		t.Fatal("accepted a stopped run")
	}
	original.complete = false
	if _, _, err := proof.running(original, claim.writer); err == nil {
		t.Fatal("accepted incomplete history")
	}
}

// A conflicting edit from a different writer cannot be ordered with the
// observation. A later edit by the same writer is outside the prefix.
func TestProgramTemplateVaultIncomparable(t *testing.T) {
	vault, runner, member := NewId(), Id{1}, Id{2}
	origin := &templateHealthOrigin{ScheduleId: NewId(), ActivationId: NewId(), ApprovalId: NewId(), ClaimId: NewId(), RunId: NewId(),
		Heads: []templateHealthHead{{WriterId: runner, Sequence: 1, Leaf: ProgramSha256{1}}, {WriterId: member}},
	}
	other := &protocol.ProgramScheduleBody{ScheduleId: origin.ScheduleId.Bytes(), State: programScheduleStateOff}
	entry := &RecordReadEntry{LogId: vault, EntryId: NewId(), State: RecordEntryLive,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{LogId: vault.Bytes(), WriterSidecarId: member.Bytes(), Seq: 1, Kind: uint32(RecordKindProgramSchedule)}},
		Copies: []*RecordEntryCopy{{StreamSidecarId: member, Version: 1, AuthPin: &bridge.AuthPin{Version: 2}}},
	}
	log := &recordReadLog{logId: vault, complete: true, pins: &recordPins{}, ordered: []*RecordReadEntry{entry}}
	at := templateHealthPosition{writer: runner, sequence: 2}
	var err error
	entry.Body, err = proto.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := origin.prefix(log, log.pins, at); err == nil {
		t.Fatal("ordered an incomparable close")
	}
	other.ScheduleId = NewId().Bytes()
	entry.Body, err = proto.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := origin.prefix(log, log.pins, at); err != nil {
		t.Fatal("independent schedule interfered", err)
	}
	other.ScheduleId = origin.ScheduleId.Bytes()
	entry.Body, err = proto.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	entry.Copies[0].StreamSidecarId = runner
	entry.Header.Header.WriterSidecarId = runner.Bytes()
	entry.Header.Header.Seq = 3
	if _, err := origin.prefix(log, log.pins, at); err != nil {
		t.Fatal("later close altered historical proof", err)
	}
}

// Another approval's request or answer says nothing about this one, whichever stream holds it: what a sidecar deposits in
// the vault stands in the stream of the device that took it in. Nor does another schedule's version that a newer build
// wrote. The same answers and versions about this approval and this schedule count, and one that doesn't read refuses. A
// deposited request under this approval's own id isn't the one its member answered, which stands in its writer's stream.
func TestProgramTemplateVaultOtherApprovals(t *testing.T) {
	vault, runner, member, server := NewId(), Id{1}, Id{2}, Id{3}
	origin := &templateHealthOrigin{ScheduleId: NewId(), ActivationId: NewId(), ApprovalId: NewId(), ClaimId: NewId(), RunId: NewId(),
		Heads: []templateHealthHead{{WriterId: runner, Sequence: 1, Leaf: ProgramSha256{1}}, {WriterId: member}, {WriterId: server}},
	}
	signed := func(kind bridge.SignedType, body proto.Message) []byte {
		return testConfigMarshal(t, &bridge.Signed{Body: testConfigMarshal(t, body), SignerId: member.Bytes(), Type: uint32(kind)})
	}
	newer := func(scheduleId Id) []byte {
		body := &protocol.ProgramScheduleBody{ScheduleId: scheduleId.Bytes()}
		body.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 5000, protowire.VarintType), 1))
		return testConfigMarshal(t, body)
	}
	other := NewId()
	for _, row := range []struct {
		name          string
		kind          RecordKind
		ours, another []byte
		passed        bool
	}{
		{name: "a deposited request", passed: true, kind: RecordKindApproval, ours: testConfigMarshal(t, &protocol.ApprovalRequest{ApprovalId: origin.ApprovalId.Bytes()}), another: testConfigMarshal(t, &protocol.ApprovalRequest{ApprovalId: other.Bytes()})},
		{name: "a deposited cancel", kind: RecordKindApprovalCancel, ours: signed(bridge.SignedType_SIGNED_APPROVAL_CANCEL, &protocol.ApprovalCancel{ApprovalId: origin.ApprovalId.Bytes()}),
			another: signed(bridge.SignedType_SIGNED_APPROVAL_CANCEL, &protocol.ApprovalCancel{ApprovalId: other.Bytes()})},
		{name: "a newer build's schedule", kind: RecordKindProgramSchedule, ours: newer(origin.ScheduleId), another: newer(other)},
	} {
		entry := &RecordReadEntry{LogId: vault, EntryId: NewId(), State: RecordEntryLive,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{LogId: vault.Bytes(), WriterSidecarId: server.Bytes(), Seq: 1, Kind: uint32(row.kind)}},
			Copies: []*RecordEntryCopy{{StreamSidecarId: member, Version: 1, AuthPin: &bridge.AuthPin{Version: 2}}},
		}
		log := &recordReadLog{logId: vault, complete: true, pins: &recordPins{}, ordered: []*RecordReadEntry{entry}}
		// whether the proof goes on without a word of the entry
		passes := func(body []byte) bool {
			entry.Body = body
			prefix, err := origin.prefix(log, log.pins, templateHealthPosition{writer: runner, sequence: 2})
			return err == nil && len(prefix.answers) == 0 && len(prefix.requests) == 0
		}
		if !passes(row.another) {
			t.Errorf("%s of another approval or schedule holds the proof", row.name)
		}
		if passed := passes(row.ours); passed != row.passed {
			t.Errorf("%s of this one is passed over: %t, want %t", row.name, passed, row.passed)
		}
		if passes([]byte{0xff}) || passes(nil) {
			t.Errorf("%s that doesn't read is passed over", row.name)
		}
	}
}

// An update, a pause or an end of the schedule by another device names the
// version it replaces. Once that is one the runner signed after observing,
// however many versions lie between, it cannot undo the observation.
func TestProgramTemplateVaultFollowing(t *testing.T) {
	vault, runner, member := NewId(), Id{1}, Id{2}
	origin := &templateHealthOrigin{ScheduleId: NewId(), ActivationId: NewId(), ApprovalId: NewId(), ClaimId: NewId(), RunId: NewId(),
		Heads: []templateHealthHead{{WriterId: runner, Sequence: 1, Leaf: ProgramSha256{1}}, {WriterId: member}},
	}
	outcome, paused, updated := NewId(), NewId(), NewId()
	version := func(id, writer Id, sequence uint64, replaces Id) *RecordReadEntry {
		return &RecordReadEntry{LogId: vault, EntryId: id, State: RecordEntryLive,
			Body:   testConfigMarshal(t, &protocol.ProgramScheduleBody{ScheduleId: origin.ScheduleId.Bytes(), Replaces: replaces.Bytes()}),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{LogId: vault.Bytes(), WriterSidecarId: writer.Bytes(), Seq: sequence, Kind: uint32(RecordKindProgramSchedule)}},
			Copies: []*RecordEntryCopy{{StreamSidecarId: writer, Version: 1, AuthPin: &bridge.AuthPin{Version: 2}}},
		}
	}
	claim, settled := version(origin.ClaimId, runner, 1, origin.ActivationId), version(outcome, runner, 3, origin.ClaimId)
	for _, row := range []struct {
		name    string
		entries []*RecordReadEntry
		ordered bool
	}{
		{name: "an update of a settled run's schedule", entries: []*RecordReadEntry{version(updated, member, 1, outcome), settled}, ordered: true},
		{name: "an update after a pause", entries: []*RecordReadEntry{version(updated, member, 2, paused), version(paused, member, 1, outcome), settled}, ordered: true},
		{name: "a pause during the run", entries: []*RecordReadEntry{version(paused, member, 1, origin.ClaimId), settled}, ordered: false},
		{name: "an update after a pause during the run", entries: []*RecordReadEntry{version(paused, member, 1, origin.ClaimId), version(updated, member, 2, paused), settled}, ordered: false},
		{name: "a replacement of no version here", entries: []*RecordReadEntry{version(updated, member, 1, NewId()), settled}, ordered: false},
		{name: "two that replace each other", entries: []*RecordReadEntry{version(paused, member, 1, updated), version(updated, member, 2, paused), settled}, ordered: false},
		{name: "a claim's id signed again later", entries: []*RecordReadEntry{version(paused, member, 1, origin.ClaimId), version(origin.ClaimId, runner, 4, outcome), settled}, ordered: false},
	} {
		log := &recordReadLog{logId: vault, complete: true, pins: &recordPins{}, ordered: append([]*RecordReadEntry{claim}, row.entries...)}
		prefix, err := origin.prefix(log, log.pins, templateHealthPosition{writer: runner, sequence: 2})
		if (err == nil) != row.ordered {
			t.Fatalf("%s: %v", row.name, err)
		}
		if err == nil && (len(prefix.schedule.versions) != 1 || prefix.schedule.versions[0].entryId != origin.ClaimId) {
			t.Fatalf("%s changed what the observation saw: %d versions", row.name, len(prefix.schedule.versions))
		}
	}
}

// The envelope is only a candidate for replay, and never a broad grant
// to replace a program, trust a definition or write under a session.
func TestProgramTemplateVaultEnvelope(t *testing.T) {
	vault, prior := NewId(), NewId()
	header := &protocol.RecordHeader{LogId: vault.Bytes(), EntryId: NewId().Bytes(), Kind: uint32(RecordKindProgram), Source: uint32(RecordSourceObserved),
		Content: []*protocol.ContentRef{{RepoId: vault.Bytes(), ObjectId: prior.Bytes(), Commitment: bytes.Repeat([]byte{3}, sha256.Size)}},
	}
	if !recordProgramRunnerHeader(&StoredRecordHeader{Header: header}) {
		t.Fatal("rejected scoped candidate")
	}
	for name, change := range map[string]func(*protocol.RecordHeader){
		"approver":           func(h *protocol.RecordHeader) { h.Source = uint32(RecordSourceApprover) },
		"session":            func(h *protocol.RecordHeader) { h.RunId = NewId().Bytes() },
		"agent":              func(h *protocol.RecordHeader) { h.AgentId = NewId().Bytes() },
		"taint":              func(h *protocol.RecordHeader) { h.Tainted = true },
		"action":             func(h *protocol.RecordHeader) { h.ActionId = []byte{1} },
		"grant":              func(h *protocol.RecordHeader) { h.GrantId = []byte{1} },
		"other vault":        func(h *protocol.RecordHeader) { h.Content[0].RepoId = NewId().Bytes() },
		"unrelated kind":     func(h *protocol.RecordHeader) { h.Kind = uint32(RecordKindProgramShare) },
		"no parent":          func(h *protocol.RecordHeader) { h.Content = nil },
		"multiple":           func(h *protocol.RecordHeader) { h.Content = append(h.Content, h.Content[0]) },
		"missing commitment": func(h *protocol.RecordHeader) { h.Content[0].Commitment = nil },
	} {
		changed := proto.Clone(header).(*protocol.RecordHeader)
		change(changed)
		if recordProgramRunnerHeader(&StoredRecordHeader{Header: changed}) {
			t.Errorf("accepted %s", name)
		}
	}
	header.Kind = uint32(RecordKindProgramSchedule)
	header.Content = nil
	if !recordProgramRunnerHeader(&StoredRecordHeader{Header: header}) {
		t.Fatal("lost original schedule authority")
	}
}
