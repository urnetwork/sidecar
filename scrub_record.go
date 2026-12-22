//go:build !ios_extension && !sidecar_http

// QD-2021. Checks a redaction's bodies against independently verified owner
// history: a writer's before it publishes one, and a reader's before it
// applies one (scrub_share.go). Embedded record bytes grant no authority.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Record format values fixed by RECORD.md section 6.4.
const (
	scrubRecordAsked           = 1
	scrubRecordRedact          = 2
	scrubRecordKept            = 3
	scrubRecordForgotten       = 4
	scrubRecordPostingCount    = 1000
	scrubRecordFingerprintSize = 8
)

// Trusted state from the reader before the candidate. Previous is the
// newest verified decision or the original to be replaced, not a content
// reference chosen by the candidate. A retired epoch stays retired.
type scrubRecordCheck struct {
	authority RecordAuthView
	vault     Id
	arrival   *RecordEntryArrival
	sequence  uint64
	leaf      [sha256.Size]byte
	previous  *RecordReadEntry
	posted    map[Id]*RecordReadEntry
	retired   bool
	history   scrubHistory
	// Independently established by the rule or the person's private decision.
	replacementSource RecordSource
}

// Verify the original bytes, device, grant at push, chain position and
// body commitment. A missing or stale pin cannot borrow current rights.
func (self *scrubRecordCheck) validate(version uint32, signed, salt, body []byte) error {
	if version != 1 || self.authority == nil || self.vault == (Id{}) || self.arrival == nil ||
		self.arrival.PushPin == nil || self.arrival.UnretainedAtHead || len(body) == 0 {
		return ErrRecordEntryRefused
	}
	checked, err := VerifyRecordEntry(self.authority, self.vault, signed, self.arrival)
	if err != nil {
		return err
	}
	header := checked.Header.Header
	commitment, err := RecordBodyCommitment(salt, body)
	if err != nil || !bytes.Equal(header.GetBodyCommitment(), commitment[:]) ||
		header.GetSeq() == 0 || header.GetSeq()-1 != self.sequence || !bytes.Equal(header.GetPrevSha256(), self.leaf[:]) ||
		(self.sequence == 0) != (self.leaf == [sha256.Size]byte{}) ||
		len(header.ProtoReflect().GetUnknown()) != 0 || !scrubRecordId(header.GetEntryId()) ||
		self.previous != nil && bytes.Equal(header.GetEntryId(), self.previous.EntryId[:]) {
		return ErrRecordEntryRefused
	}
	switch checked.Header.Kind() {
	case RecordKindRedaction:
		row := &protocol.RedactionBody{}
		if proto.Unmarshal(body, row) == nil && self.validDecision(row, header) {
			return nil
		}
	case RecordKindRedacted:
		row := &protocol.RedactedBody{}
		if proto.Unmarshal(body, row) == nil && self.validReplacement(row, header) {
			return nil
		}
	}
	return ErrRecordEntryRefused
}

// A complete, nonzero record id.
func scrubRecordId(data []byte) bool {
	id, err := IdFromBytes(data)
	return err == nil && id != (Id{})
}

// A referenced opening must be in this vault, current and verifiable.
// A generic commitment or name from another stream is insufficient.
func (self *scrubRecordCheck) matches(ref *protocol.ContentRef) bool {
	prior := self.previous
	if ref == nil || len(ref.ProtoReflect().GetUnknown()) != 0 || prior == nil ||
		!self.names(prior, ref.GetObjectId()) && !self.holds(prior, ref.GetObjectId()) {
		return false
	}
	return bytes.Equal(ref.GetRepoId(), self.vault[:]) && bytes.Equal(ref.GetCommitment(), prior.Header.Header.GetBodyCommitment())
}

// An entry of this log whose key is gone: its verified header still names it and what its body committed to.
func (self *scrubRecordCheck) names(entry *RecordReadEntry, id []byte) bool {
	return entry != nil && entry.State.KeyGone() && entry.LogId == self.vault && scrubRecordId(id) &&
		bytes.Equal(entry.EntryId[:], id) && entry.Header != nil && entry.Header.Header != nil &&
		bytes.Equal(entry.Header.Header.GetEntryId(), id)
}

// A readable, verified entry, with its original commitment, in this log.
func (self *scrubRecordCheck) holds(entry *RecordReadEntry, id []byte) bool {
	if entry == nil || entry.BodyInvalid || entry.State != RecordEntryLive && entry.State != RecordEntryArchived || entry.LogId != self.vault ||
		!scrubRecordId(id) || !bytes.Equal(entry.EntryId[:], id) || entry.Header == nil || entry.Header.Header == nil {
		return false
	}
	header := entry.Header.Header
	digest, err := RecordBodyCommitment(entry.Salt, entry.CommittedBody())
	return err == nil && bytes.Equal(header.GetEntryId(), id) && bytes.Equal(header.GetLogId(), self.vault[:]) &&
		bytes.Equal(header.GetBodyCommitment(), digest[:])
}

// Constrain labels to schema names. The default generic class of an
// unknown rule is not sufficient evidence that the rule exists.
func scrubRecordLabels(row *protocol.RedactionBody) bool {
	rule := row.GetRule()
	switch rule {
	case scrubRuleRedact, scrubRuleVariable, scrubRuleAwsSecretKey:
	default:
		if !slices.ContainsFunc(redactCompiledRules(), func(compiled *redactCompiledRule) bool {
			return compiled.rule.id == rule
		}) {
			return false
		}
	}
	if row.GetClass() != string(ScrubRuleIdClass(rule)) || row.GetClass() == string(ScrubClassPii) {
		return false
	}
	switch row.GetFirstSeenPlace() {
	case "", "prompt", "model_call", "model_output", "tool_input", "tool_result", "transcript", "session_entry", "redact":
	default:
		return false
	}
	switch row.GetService() {
	case "", "model", "service_call", "bash":
	default:
		return false
	}
	windowed := row.GetLength() != 0 && len(row.GetFingerprint()) == scrubRecordFingerprintSize
	bare := row.GetLength() == 0 && len(row.GetFingerprint()) == 0
	switch {
	case rule == scrubRuleVariable || rule == scrubRuleRedact:
		return windowed
	case scrubRecordRuleFinds(rule):
		return bare
	}
	return windowed || bare
}

// Whether rule finds its value wherever it stands, by the value's own form: a vendor's or ur's. Any other rule may need
// the words around it, as a key pair's other half needs the pair, so its decisions carry a length and fingerprint, which
// find a bare copy (RECORD.md section 6.4).
func scrubRecordRuleFinds(rule string) bool {
	class := ScrubRuleIdClass(rule)
	return rule != scrubRuleAwsSecretKey && (class == ScrubClassVendor || class == ScrubClassAlways)
}

// A schema field must exist on the referenced record. Only captured
// content can be a posting. It cannot point at a decision or a key.
func (self *scrubRecordCheck) validPosting(posting *protocol.RedactionPosting) bool {
	if posting == nil || len(posting.ProtoReflect().GetUnknown()) != 0 || !scrubRecordId(posting.GetEntryId()) {
		return false
	}
	entry := self.posted[recordIdOf(posting.GetEntryId())]
	if !self.holds(entry, posting.GetEntryId()) {
		return false
	}
	field := posting.GetField()
	switch entry.Kind() {
	case RecordKindTranscript:
		return field == "lines"
	case RecordKindToolCall:
		return field == "input" || field == "output" || field == "paths"
	case RecordKindHookEvent:
		return field == "payload"
	case RecordKindBlob:
		return field == "path" || field == "content"
	case RecordKindSessionEntry:
		return field == "item"
	}
	return false
}

// Verify state, method and source together. Redaction cannot be undone by
// keeping or asking again, and a forgotten epoch cannot be resurrected.
func (self *scrubRecordCheck) validDecision(row *protocol.RedactionBody, header *protocol.RecordHeader) bool {
	if self.retired || len(row.Postings) > scrubRecordPostingCount {
		return false
	}
	seen := map[Id]map[string]bool{}
	for _, posting := range row.Postings {
		if !self.validPosting(posting) {
			return false
		}
		id := recordIdOf(posting.EntryId)
		if seen[id] == nil {
			seen[id] = map[string]bool{}
		}
		if seen[id][posting.Field] {
			return false
		}
		seen[id][posting.Field] = true
	}
	var before *protocol.RedactionBody
	if self.previous == nil {
		if row.Replaces != nil || row.State == scrubRecordForgotten {
			return false
		}
	} else {
		if !self.matches(row.Replaces) || self.previous.Kind() != RecordKindRedaction {
			return false
		}
		if !self.previous.State.KeyGone() {
			before = &protocol.RedactionBody{}
			if proto.Unmarshal(self.previous.CommittedBody(), before) != nil {
				return false
			}
		}
	}
	return scrubRecordDecision(row, before, RecordSource(header.GetSource()), header.GetTimeMillis())
}

// The decision itself: its labels, that it follows before, nil for a value's first or for a version whose predecessor's
// key is gone, and that its source, taken at timeMs on its writer's clock, may make it. Times of two devices' clocks are
// never compared, so a clock that runs behind cannot turn a person's redaction away.
func scrubRecordDecision(row *protocol.RedactionBody, before *protocol.RedactionBody, source RecordSource, timeMs int64) bool {
	if len(row.ProtoReflect().GetUnknown()) != 0 || len(row.ValueHmac) != sha256.Size || row.Epoch == 0 || row.FirstSeenMs <= 0 ||
		!scrubRecordLabels(row) || len(row.FirstSeenRunId) != 0 && !scrubRecordId(row.FirstSeenRunId) {
		return false
	}
	if row.Replaces == nil && timeMs < row.FirstSeenMs {
		return false
	}
	if before != nil {
		if !bytes.Equal(before.ValueHmac, row.ValueHmac) || before.Epoch != row.Epoch || before.Rule != row.Rule || before.Class != row.Class ||
			before.FirstSeenMs != row.FirstSeenMs || before.FirstSeenPlace != row.FirstSeenPlace ||
			before.Service != row.Service || !bytes.Equal(before.FirstSeenRunId, row.FirstSeenRunId) ||
			before.Length != row.Length || !bytes.Equal(before.Fingerprint, row.Fingerprint) ||
			before.State == scrubRecordForgotten ||
			before.State == scrubRecordRedact && (row.State == scrubRecordKept || row.State == scrubRecordAsked) ||
			before.State == scrubRecordKept && row.State == scrubRecordAsked {
			return false
		}
	}
	always := row.Class == string(ScrubClassAlways)
	if row.State == scrubRecordAsked {
		return !always && row.Rule != scrubRuleRedact && source == RecordSourceObserved &&
			row.DecidedBy == "" && row.DecidedHow == "" && row.DecidedMs == 0
	}
	if row.DecidedMs <= 0 || row.Replaces == nil && row.DecidedMs < row.FirstSeenMs || timeMs < row.DecidedMs {
		return false
	}
	if row.DecidedBy == RedactionDeciderRule {
		return always && row.State == scrubRecordRedact && row.DecidedHow == RedactionDecidedRule && source == RecordSourceObserved
	}
	if source != RecordSourceApprover || row.DecidedBy != RedactionDeciderYou {
		return false
	}
	switch row.State {
	case scrubRecordKept:
		return !always && row.Rule != scrubRuleRedact && (row.DecidedHow == RedactionDecidedCard || row.DecidedHow == RedactionDecidedDropped)
	case scrubRecordRedact:
		return !always && (row.DecidedHow == RedactionDecidedCard || row.DecidedHow == RedactionDecidedRedact)
	case scrubRecordForgotten:
		return row.DecidedHow == "forget"
	}
	return false
}

// Rebuild a candidate from the verified predecessor and the local list.
// Exact bytes are required. No signed authority, chain, opaque or unknown
// kind can be replaced here. Other kinds stay closed until implemented.
func (self *scrubRecordCheck) validReplacement(row *protocol.RedactedBody, header *protocol.RecordHeader) bool {
	if len(row.ProtoReflect().GetUnknown()) != 0 || !self.matches(row.Original) || self.previous.State.KeyGone() || !scrubRecordId(row.ErasureId) ||
		len(row.Body) == 0 || self.history.RedactionList == nil || self.history.preview ||
		(self.replacementSource != RecordSourceObserved && self.replacementSource != RecordSourceApprover) ||
		RecordSource(header.GetSource()) != self.replacementSource || bytes.Equal(header.GetEntryId(), row.ErasureId) ||
		bytes.Equal(row.Original.ObjectId, row.ErasureId) {
		return false
	}
	kind := self.previous.Kind()
	original := self.previous.CommittedBody()
	if kind == RecordKindRedacted {
		previous := &protocol.RedactedBody{}
		if proto.Unmarshal(original, previous) != nil || bytes.Equal(previous.ErasureId, row.ErasureId) {
			return false
		}
		kind, original = RecordKind(previous.OriginalKind), previous.Body
	}
	if uint32(kind) != row.OriginalKind {
		return false
	}
	switch kind {
	case RecordKindTranscript, RecordKindToolCall, RecordKindHookEvent, RecordKindBlob, RecordKindSessionEntry:
	default:
		return false
	}
	message, ok := kind.NewBody()
	if !ok || proto.Unmarshal(original, message) != nil || RecordBodyValidate(kind, message) != nil {
		return false
	}
	if node, ok := message.(*protocol.SessionEntryBody); ok {
		if !self.history.projectRoot(node) {
			return false
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(node)
		return err == nil && bytes.Equal(encoded, row.Body) && RecordBodyValidate(kind, node) == nil
	}
	var lines []byte
	if transcript, ok := message.(*protocol.TranscriptBody); ok {
		lines = transcript.Lines
	}
	count, err := self.history.projectHistoryMessage(message.ProtoReflect())
	if err != nil || count == 0 {
		return false
	}
	if transcript, ok := message.(*protocol.TranscriptBody); ok {
		transcript.Links, err = self.history.moveHistorySpans(lines, transcript.Lines, transcript.Links, true)
		if err != nil {
			return false
		}
	}
	if blob, ok := message.(*protocol.BlobBody); ok {
		sum := sha256.Sum256(blob.Content)
		blob.Sha256 = sum[:]
		blob.Size = uint64(len(blob.Content))
		blob.Redacted = true
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	return err == nil && bytes.Equal(encoded, row.Body) && RecordBodyValidate(kind, message) == nil
}

// A self-contained root can be checked without trusting a submitted parent,
// sibling, or piece. A parent or blob requires its own authenticated set.
// Retake the detached node's hashes after dropping its affected links.
func (self scrubHistory) projectRoot(node *protocol.SessionEntryBody) bool {
	if len(node.ParentNodeId) != 0 || len(node.SameAs) != 0 || len(node.Parts) != 0 || SessionNodeCheck(node, nil) != nil ||
		len(node.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	clean, count, err := self.projectHistoryJson(node.Item)
	if err != nil {
		return false
	}
	links := make([]*protocol.FileLink, 0, len(node.Links))
	for _, link := range node.Links {
		drop, err := self.dropLink(link)
		if err != nil {
			return false
		}
		if !drop {
			links = append(links, link)
		}
	}
	if count == 0 && len(links) == len(node.Links) {
		return false
	}
	node.Links = links
	if count != 0 {
		canonical, err := CanonicalJson(clean)
		if err != nil || uint64(node.Redactions)+uint64(count) > uint64(^uint32(0)) {
			return false
		}
		node.Links, err = self.moveHistorySpans(node.Item, canonical, node.Links, false)
		if err != nil {
			return false
		}
		node.Item = canonical
		node.Redactions += uint32(count)
		item := sessionItemSha256(node.Item)
		chain := sessionChainSha256(nil, item[:])
		node.ItemSha256 = item[:]
		node.ChainSha256 = chain[:]
	}
	return SessionNodeCheck(node, nil) == nil
}
