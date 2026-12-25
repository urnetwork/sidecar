//go:build !ios_extension && !sidecar_http

// QD-2021 candidate bodies and their refusal boundaries. No writer is
// enabled by these tests. The signatures and commitments are real, over
// freshly made local fixtures.
package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"maps"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One synthetic writer and the independently checked owner of its log.
type testScrubRecordAuth struct {
	*fuzzRecordAuth
	memberId Id
	consent  bool
}

// Preserve the member and vault predicates at the one fixture pin.
func (self *testScrubRecordAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	if _, err := self.fuzzRecordAuth.At(pin); err != nil {
		return nil, err
	}
	return self, nil
}

// Reject a tagged or unrelated writer.
func (self *testScrubRecordAuth) Member(id Id) (Id, bool) {
	return self.memberId, id == self.writerId
}

// Resolve only this member's own vault.
func (self *testScrubRecordAuth) Vault(id Id) (Id, bool) {
	return self.logId, id == self.memberId
}

// Consent can be withdrawn even while the fixture still grants a write.
func (self *testScrubRecordAuth) Consented(repoId Id, sidecarId Id) bool {
	return self.consent && self.fuzzRecordAuth.Consented(repoId, sidecarId)
}

// The exact bytes the wire uses, including a synthetic record's body.
func testScrubEncode(t *testing.T, message proto.Message) []byte {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A separately opened, verified predecessor and its private reference.
func testScrubPrior(t *testing.T, vault Id, kind RecordKind, message proto.Message) (*RecordReadEntry, *protocol.ContentRef) {
	t.Helper()
	salt := bytes.Repeat([]byte{13}, RecordSaltByteCount)
	wire := testScrubEncode(t, message)
	commitment, err := RecordBodyCommitment(salt, wire)
	if err != nil {
		t.Fatal(err)
	}
	entryId := NewId()
	header := &protocol.RecordHeader{EntryId: entryId.Bytes(), LogId: vault.Bytes(), Kind: uint32(kind), BodyCommitment: commitment[:]}
	entry := &RecordReadEntry{
		LogId: vault, EntryId: entryId, State: RecordEntryLive, Version: 1,
		Header: &StoredRecordHeader{Header: header}, Salt: salt, Body: wire,
	}
	return entry, &protocol.ContentRef{RepoId: vault.Bytes(), ObjectId: entryId.Bytes(), Commitment: bytes.Clone(commitment[:])}
}

// A decision verifies against the pinned writer and the complete opening.
// Neither a replay nor loss of the grant can pass a second check.
func TestScrubRecordSignedDecision(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, bridge.SigningSeedByteCount))
	auth := &testScrubRecordAuth{
		fuzzRecordAuth: &fuzzRecordAuth{
			pin:       &bridge.AuthPin{Version: 9, Chain: bytes.Repeat([]byte{9}, sha256.Size)},
			publicKey: testIdentityPublicKey(key), writerId: NewId(), logId: NewId(),
		}, memberId: NewId(), consent: true,
	}
	row := &protocol.RedactionBody{
		Rule: "github-pat", Class: "vendor", Epoch: 1, ValueHmac: bytes.Repeat([]byte{0x31}, sha256.Size),
		FirstSeenMs: 25, FirstSeenRunId: NewId().Bytes(), FirstSeenPlace: "prompt", State: scrubRecordAsked,
	}
	entry, ref := testScrubPrior(t, auth.logId, RecordKindRedaction, row)
	check := &scrubRecordCheck{authority: auth, vault: auth.logId, arrival: &RecordEntryArrival{PushPin: auth.pin, StreamSidecarId: auth.writerId}}
	header := entry.Header.Header
	header.Seq, header.PrevSha256, header.WriterSidecarId = 1, make([]byte, sha256.Size), auth.writerId.Bytes()
	header.TimeMillis, header.Source, header.PolicyVersion = 30, uint32(RecordSourceObserved), 9
	sign := func() []byte {
		wire := testScrubEncode(t, header)
		return testScrubEncode(t, &bridge.Signed{
			Type: uint32(bridge.SignedType_SIGNED_RECORD_HEADER), SignerId: auth.writerId.Bytes(), Body: wire,
			Signature: testRecordSigningKey(key).Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, wire),
		})
	}
	signed := sign()
	if err := check.validate(1, signed, entry.Salt, entry.Body); err != nil {
		t.Fatal(err)
	}
	if check.validate(2, signed, entry.Salt, entry.Body) == nil || check.validate(1, signed, entry.Salt, append(bytes.Clone(entry.Body), 0)) == nil {
		t.Fatal("accepted a different version or opening")
	}
	auth.consent = false
	if check.validate(1, signed, entry.Salt, entry.Body) == nil {
		t.Fatal("accepted an unconsented writer")
	}
	auth.consent = true
	check.arrival.UnretainedAtHead = true
	if check.validate(1, signed, entry.Salt, entry.Body) == nil {
		t.Fatal("accepted a missing push authority")
	}
	check.arrival.UnretainedAtHead = false
	header.Source = uint32(RecordSourceAgent)
	if check.validate(1, sign(), entry.Salt, entry.Body) == nil {
		t.Fatal("accepted an agent as the decider")
	}
	header.Source = uint32(RecordSourceObserved)
	check.sequence = 1
	check.leaf = RecordLeafHash(testScrubEncode(t, header))
	if check.validate(1, signed, entry.Salt, entry.Body) == nil {
		t.Fatal("accepted the same sequence twice")
	}
	check.previous = entry
	decision := proto.Clone(row).(*protocol.RedactionBody)
	decision.State, decision.DecidedHow, decision.DecidedBy, decision.DecidedMs = scrubRecordRedact, RedactionDecidedCard, RedactionDeciderYou, 28
	decision.Replaces = ref
	next := &protocol.RecordHeader{Source: uint32(RecordSourceApprover), TimeMillis: 30}
	if !check.validDecision(decision, next) {
		t.Fatal("refused a bound decision")
	}
	for _, change := range []func(*protocol.RedactionBody){
		func(r *protocol.RedactionBody) { r.ValueHmac[sha256.Size-1]++ },
		func(r *protocol.RedactionBody) { r.Epoch++ },
		func(r *protocol.RedactionBody) { r.Replaces.Commitment[0]++ },
		func(r *protocol.RedactionBody) { r.Replaces.RepoId = NewId().Bytes() },
		func(r *protocol.RedactionBody) { r.FirstSeenPlace = "private context" },
		func(r *protocol.RedactionBody) { r.DecidedBy = RedactionDeciderRule },
		func(r *protocol.RedactionBody) { r.Rule = "custom free text" },
		func(r *protocol.RedactionBody) { r.Fingerprint = []byte("fragment") },
		func(r *protocol.RedactionBody) { r.ProtoReflect().SetUnknown([]byte{0x78, 0x01}) },
	} {
		candidate := proto.Clone(decision).(*protocol.RedactionBody)
		change(candidate)
		if check.validDecision(candidate, next) {
			t.Fatal("accepted a changed identity, private field or invalid decision")
		}
	}
	check.retired = true
	if check.validDecision(decision, next) {
		t.Fatal("revived a retired epoch")
	}
}

// A replacement is only the verified prior capture with the local masks
// applied. It is not an independent way to insert arbitrary new content.
func TestScrubRecordReplacement(t *testing.T) {
	vault := NewId()
	list := newTestRedactionList(t, nil, 45)
	if _, err := list.Redact([]byte("violet")); err != nil {
		t.Fatal(err)
	}
	original := &protocol.TranscriptBody{FirstLine: 1, LineCount: 1, Lines: []byte("only violet and blue")}
	prior, ref := testScrubPrior(t, vault, RecordKindTranscript, original)
	check := &scrubRecordCheck{vault: vault, previous: prior, history: scrubHistory{RedactionList: list}, replacementSource: RecordSourceApprover, posted: map[Id]*RecordReadEntry{prior.EntryId: prior}}
	next := &protocol.RecordHeader{Source: uint32(RecordSourceApprover), EntryId: NewId().Bytes()}
	projected := proto.Clone(original).(*protocol.TranscriptBody)
	if count, err := check.history.projectHistoryMessage(projected.ProtoReflect()); err != nil || count != 1 || bytes.Contains(projected.Lines, []byte("violet")) {
		t.Fatal("projection failed")
	}
	row := &protocol.RedactedBody{Original: ref, OriginalKind: uint32(RecordKindTranscript), Body: testScrubEncode(t, projected), ErasureId: NewId().Bytes()}
	if !check.validReplacement(row, next) {
		t.Fatal("valid replacement refused")
	}
	posting := &protocol.RedactionPosting{EntryId: prior.EntryId.Bytes(), Field: "lines"}
	if !check.validPosting(posting) {
		t.Fatal("valid schema posting refused")
	}
	posting.Field = "private text"
	if check.validPosting(posting) {
		t.Fatal("free text accepted as a field")
	}
	for _, change := range []func(*protocol.RedactedBody){
		func(r *protocol.RedactedBody) { r.OriginalKind = uint32(RecordKindApproval) },
		func(r *protocol.RedactedBody) { r.OriginalKind = uint32(RecordKindRedacted) },
		func(r *protocol.RedactedBody) { r.Body = bytes.Clone(prior.Body) },
		func(r *protocol.RedactedBody) { r.Original.Commitment[0]++ },
		func(r *protocol.RedactedBody) { r.ErasureId = nil },
	} {
		candidate := proto.Clone(row).(*protocol.RedactedBody)
		change(candidate)
		if check.validReplacement(candidate, next) {
			t.Fatal("accepted a substituted replacement")
		}
	}
	if _, err := list.Redact([]byte("blue")); err != nil {
		t.Fatal(err)
	}
	check.previous, ref = testScrubPrior(t, vault, RecordKindRedacted, row)
	if _, err := check.history.projectHistoryMessage(projected.ProtoReflect()); err != nil {
		t.Fatal(err)
	}
	second := &protocol.RedactedBody{Original: ref, OriginalKind: uint32(RecordKindTranscript), Body: testScrubEncode(t, projected), ErasureId: NewId().Bytes(), First: row.Original}
	if !check.validReplacement(second, next) {
		t.Fatal("refused a single layer over the prior replacement")
	}
}

// The three private kinds have a writer and go into no export, and a body of none of their shape is refused.
func TestScrubRecordKindsStayPrivate(t *testing.T) {
	id, mac := NewId().Bytes(), bytes.Repeat([]byte{5}, sha256.Size)
	original := &protocol.ContentRef{RepoId: id, ObjectId: id, Commitment: mac}
	whole := map[RecordKind]proto.Message{
		RecordKindRedaction: &protocol.RedactionBody{Epoch: 1, ValueHmac: mac, FirstSeenMs: 1, State: scrubRecordAsked},
		RecordKindRedacted: &protocol.RedactedBody{
			Original: original, OriginalKind: uint32(RecordKindNote), ErasureId: id,
			Body: testScrubEncode(t, &protocol.CoordinationBody{Text: "[REDACTED:redact:01020304]"}),
		},
		RecordKindRedactionConfirm: &protocol.RedactionConfirmBody{DecisionIds: [][]byte{id}},
	}
	for kind, body := range whole {
		entry, _ := testScrubPrior(t, NewId(), kind, body)
		if !kind.Writable() || !kind.privateRedaction() || (&RecordExportArgs{}).takes(entry) {
			t.Fatalf("%s has no writer, or an export takes it", kind)
		}
		if err := RecordBodyValidateStored(kind, entry.Body); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	for name, refused := range map[string]struct {
		kind RecordKind
		body proto.Message
	}{
		"a fingerprint of no length":        {kind: RecordKindRedaction, body: &protocol.RedactionBody{Epoch: 1, ValueHmac: mac, FirstSeenMs: 1, State: 1, Fingerprint: mac[:8]}},
		"a state past the format's":         {kind: RecordKindRedaction, body: &protocol.RedactionBody{Epoch: 1, ValueHmac: mac, FirstSeenMs: 1, State: 5}},
		"a replacement of a signed kind":    {kind: RecordKindRedacted, body: &protocol.RedactedBody{Original: original, OriginalKind: uint32(RecordKindApprovalDecision), ErasureId: id, Body: mac}},
		"a replacement of a log's own kind": {kind: RecordKindRedacted, body: &protocol.RedactedBody{Original: original, OriginalKind: uint32(RecordKindErasure), ErasureId: id, Body: testScrubEncode(t, &protocol.ErasureBody{ErasureId: id, EntryIds: [][]byte{id}, Reason: 1})}},
		"a replacement of a replacement":    {kind: RecordKindRedacted, body: &protocol.RedactedBody{Original: original, OriginalKind: uint32(RecordKindRedacted), ErasureId: id, Body: []byte{1}}},
		"a confirmation of nothing":         {kind: RecordKindRedactionConfirm, body: &protocol.RedactionConfirmBody{}},
		"a rescan of no time":               {kind: RecordKindRedactionConfirm, body: &protocol.RedactionConfirmBody{RulesVersion: 4}},
		"a rescan of no rules":              {kind: RecordKindRedactionConfirm, body: &protocol.RedactionConfirmBody{RulesReadMs: 1_800_000_000_000}},
		"a sweep that names no decision":    {kind: RecordKindRedactionConfirm, body: &protocol.RedactionConfirmBody{Sweeps: []*protocol.RedactionSweep{{PlaceCount: 1}}}},
		"a confirmation of a cut-short id":  {kind: RecordKindRedactionConfirm, body: &protocol.RedactionConfirmBody{DecisionIds: [][]byte{id[:15]}}},
		"an erasure for a reason past five": {kind: RecordKindErasure, body: &protocol.ErasureBody{ErasureId: id, EntryIds: [][]byte{id}, Reason: 6}},
	} {
		if RecordBodyValidate(refused.kind, refused.body) == nil {
			t.Fatalf("%s was admitted", name)
		}
	}
}

// A device's word that it looked the history through counts only from a writer that could rewrite the vault when it pushed
// it, the newest rules' over older ones', and names no time after its own push.
func TestScrubConfirmFoldTakesOnlyARewritersRescan(t *testing.T) {
	admin, other := NewId(), NewId()
	word := func(writerId Id, version uint32, readMillis int64) *RecordReadEntry {
		return &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, PushTimeMillis: 5000,
			Body: testScrubEncode(t, &protocol.RedactionConfirmBody{RulesVersion: version, RulesReadMs: readMillis}),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(RecordKindRedactionConfirm), WriterSidecarId: writerId.Bytes(),
			}}}
	}
	entries := []*RecordReadEntry{word(other, 4, 3000), word(admin, 3, 2000), word(admin, 4, 9000), word(admin, 3, 4000)}
	confirms := scrubConfirmFold(entries, nil, func(entry *RecordReadEntry) bool {
		return Id(entry.Header.Header.GetWriterSidecarId()) == admin
	})
	if want := map[Id]scrubRescan{admin: {rulesVersion: 4, readMillis: 5000}}; !maps.Equal(confirms.rescans, want) {
		t.Fatalf("the vault's words read as %+v, not %+v", confirms.rescans, want)
	}
}

// A redaction's erasure counts only from a writer that could rewrite the vault's history when it pushed it: another
// one's asks no device of the person to confirm it.
func TestScrubConfirmFoldTakesOnlyARewritersErasure(t *testing.T) {
	admin, other := NewId(), NewId()
	erasure := func(writerId Id, reason uint32) (*RecordReadEntry, Id) {
		erasureId := NewId()
		body, err := proto.Marshal(&protocol.ErasureBody{ErasureId: erasureId.Bytes(), EntryIds: [][]byte{NewId().Bytes()}, Reason: reason})
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Body: body, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			Kind: uint32(RecordKindErasure), WriterSidecarId: writerId.Bytes(),
		}}}, erasureId
	}
	adminEntry, adminErasureId := erasure(admin, recordErasureReasonRedaction)
	otherEntry, _ := erasure(other, recordErasureReasonRedaction)
	personEntry, _ := erasure(admin, uint32(RecordErasureReasonPerson))
	confirms := scrubConfirmFold([]*RecordReadEntry{otherEntry, adminEntry, personEntry}, nil, func(entry *RecordReadEntry) bool {
		return Id(entry.Header.Header.GetWriterSidecarId()) == admin
	})
	if len(confirms.redactions) != 1 || confirms.redactions[0] != adminErasureId {
		t.Errorf("the redactions' erasures are %v, want %s", confirms.redactions, adminErasureId)
	}
}
