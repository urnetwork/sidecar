// RECORD.md section 5.2's sealing, in section 5.3's order, and its opening, on every leg: the writer's RecordSeal,
// RecordOpen for readers (section 5.5's body step), and recordOpenCheck for ingesters (section 5.4's body step), which
// checks what RecordOpen does as the sealed body streams by, so a deposit's one entry past its batch's bound is never
// read whole (owner decision 815).
//
// An entry is built in one order: the caller redacts (§16.7), then RecordSeal marshals the body once with
// Deterministic: true and keeps those bytes, draws the entry_id, the key, the salt and the nonce, commits, seals the
// body, takes the next (seq, prev_sha256) of its log's chain, signs, and journals (record_chain.go), all before the
// entry can leave the daemon. The key and salt are 32 random bytes each, per entry, never reused (owner decision
// 61): together they are the entry's slot row, key || salt, which leaves the daemon only wrapped, under fek_g in a
// slot object (§11.6) or sealed to a drop key in a deposit (§11.12), and an ERASE that names the row erases the body
// for good (§16.8). The entry file holding the RecordEntry is sealed again by the binding under the file's own key,
// which erasing this one leaves alone, so headers and chains still verify after erasure.
//
// sealed_body is 24 random nonce bytes || XChaCha20-Poly1305(key, nonce, body, aad), §11.6's AEAD in one shot, aad
// "urnetwork-sidecar-v1/record-seal" || log_id || entry_id, so a body moved to another entry or log does not open.
// x/crypto opens and seals such a message only whole, so recordOpenCheck and recordSealBody compose the same AEAD from
// its parts, ChaCha20 under XChaCha20's nonce and Poly1305, as x/crypto's own open and seal compose them (RFC 8439
// §2.8).
//
// A body-apart kind's body past 1 MiB comes from a source (RecordSealArgs.BodySource) and is sealed a chunk at a time
// into its own journal file beside its entry's journal record (record_chain.go), its commitment hashed as it streams
// by, so neither it nor its sealed body is ever whole here (owner decision 815). An agent's body is no exception: its
// subkey signs log_id || entry_id || SHA-256(body) at RecordEntry.version 3, so such a body streams through its hash
// before it streams through the seal (owner decision 815's follow-up 17; D-RECORD-17). Only the identity key signs the
// header (§6.9): agent ids stay sealed inside it, and from M6 an agent subkey signs inside the body, never the header.
//
// DESIGN-COMPUTE §24.5's session entries, kinds 54 and 55, seal as any entry and file their sealed body apart
// (CTXH-M11-02, D-CTXH-10): EntryBytes writes the RecordEntry with sealed_body empty and body_apart set, for e/<n>, and
// BodyBytes the sealed body alone, for s/<n>. The leaf covers the signed header alone, so filing the body apart changes
// no leaf and no chain. A deposit, which only an ingester opens, carries the entry whole, and the ingester files it
// apart in its own stream.
//
// Package-level functions are safe for concurrent use. A RecordSealedEntry is not: it holds its key and salt, which
// Clear wipes once the entry is pushed or deposited.

package sidecar

import (
	"bytes"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// RECORD.md section 5.2's sizes and domain, which are format values.
const (
	// An entry's body key, drawn per entry and never reused (owner decision 61).
	RecordKeyByteCount = chacha20poly1305.KeySize
	// key || salt, the plaintext of an entry's slot row: 64 bytes, 104 wrapped with its nonce and tag, so 64 rows fit
	// a slot object inside 8 KiB (§11.6).
	RecordSlotRowByteCount = RecordKeyByteCount + RecordSaltByteCount
	// sealed_body's leading nonce.
	RecordSealNonceByteCount = chacha20poly1305.NonceSizeX

	recordSealDomain = "urnetwork-sidecar-v1/record-seal"
	// x/crypto's bound on an XChaCha20-Poly1305 message, ciphertext and tag, past which its Open panics
	recordSealMessageMaxByteCount = 1<<38 - 48
	// the least a sealed body holds: its nonce and its tag
	recordSealedBodyMinByteCount = RecordSealNonceByteCount + chacha20poly1305.Overhead
	// RecordEntry.version: 1, whose sealed plaintext is the kind's body, and 2 and 3, M6's agent-signed bodies, whose
	// sealed plaintext is an AgentSignedBody holding it, the subkey signing the body itself at 2 and its SHA-256 at 3,
	// each under its own tag (RECORD.md section 5.3's agent key row, record_agent_body.go). A writer seals 3, and a
	// reader takes both (owner decision 815's follow-up 17; D-RECORD-17).
	recordEntryVersion          = 1
	recordEntryVersionAgent     = 2
	recordEntryVersionAgentHash = 3
	// RecordEntry's field numbers (§16.8), which EntryBytes writes by hand so an entry's bytes never move with how
	// protobuf encodes (record_seal_test.go holds them to the descriptor).
	recordEntryHeaderField     = 1
	recordEntrySealedBodyField = 2
	recordEntryKeySlotIdField  = 3
	recordEntryVersionField    = 4
	recordEntryKeyIndexField   = 5
	// DESIGN-COMPUTE §24.5's body_apart
	recordEntryBodyApartField = 6
)

var (
	// What a writer asked to seal breaks a rule a header or body holds, or its signer answered as another sidecar:
	// nothing was journaled, and the log's next seq is still the one it was.
	ErrRecordSealInvalid = errors.New("record seal invalid")
	// A sealed_body that does not open under its key and aad, or a body whose commitment is not the header's: RECORD.md
	// section 5.5's invalid body, which a reader alarms on and shows as invalid, its header standing, and section 5.4's,
	// which an ingester consumes unrecorded.
	ErrRecordBodyInvalid = errors.New("record body invalid")
	// A provenance signer's answer for an agent it will not sign for now: the entry seals version 1, its agent the
	// writer's word, rather than not at all.
	ErrRecordAgentUnsigned = errors.New("record agent provenance not signed")
)

// One entry for one log, as RecordSeal takes it: every header field the writer chooses. Sealing sets the rest:
// entry_id, writer_sidecar_id, seq, prev_sha256 and body_commitment. Routing, taint and the run belong to the writer
// (RECORD.md sections 4.2 and 5.3), which fills these from them.
type RecordSealArgs struct {
	// The log's repo id.
	LogId Id
	// A kind RECORD.md section 6.3 names, never a derived name.
	Kind RecordKind
	// Section 6.3's source for the kind's writer: never 0.
	Source RecordSource
	// None exactly when AgentId is nil (section 6.2).
	AgentSource RecordAgentSource
	AgentId     *Id
	RunId       *Id
	// 32 bytes (§16.6's action_id, or a tool's, section 4.4), or empty.
	ActionId []byte
	// The capture time on this writer's clock: for spooled capture, when it was captured, not when it is sealed.
	// Order never rests on it (section 5.3's time row).
	TimeMillis int64
	// The run's bit at sealing, failing closed (section 5.3's tainted row).
	Tainted bool
	Content []*protocol.ContentRef
	// The writer's AuthPin version.
	PolicyVersion uint64
	// The grant the action ran under (AclGrantId, 32 bytes), or empty.
	GrantId []byte
	// The kind's one body message (section 6.4), marshaled once here with Deterministic: true: for approval_decision,
	// approval_cancel and retention a Signed of the kind's own type. Exactly one of Body, StoredBody and BodySource.
	Body proto.Message
	// The body as stored, sealed exactly as given and never re-encoded: an ApprovalRequest, or a decision's or a
	// cancel's Signed, whose request_sha256 and payload_sha256 bind these bytes (§16.8), and a spooled draft's body,
	// marshaled once when it was captured. It must parse as the kind's message.
	StoredBody []byte
	// A body-apart kind's body as stored, past 1 MiB, from a source too large to hold whole: sealed a chunk at a time
	// into its own journal file and never read whole, nor parsed here, so its builder answers for its encoding (the
	// writer's session_blob, RecordDraft.BodyContent; owner decision 815). Read during RecordSeal alone.
	BodySource BlobSource
	// Opaque to the seal and the chain, and kept in the entry's journal record: the writer's id for a capture it
	// replays from the spool, so a replay after a kill tells a capture it sealed from a new one. Never leaves the
	// device.
	CaptureId []byte
	// Sidecar.SignProvenance, for an entry an agent filed: set with AgentId, the entry seals as version 3, its sealed
	// plaintext an AgentSignedBody whose agent's subkey signs the body's SHA-256, a body from BodySource streaming
	// through the hash (RECORD.md section 5.3's agent key row; owner decision 815's follow-up 17). Nil seals version
	// 1, whose agent is the writer's word. ErrAgentSubkeyRevoked from it seals version 1 too, since this daemon signs
	// nothing more for a revoked agent, as does ErrRecordAgentUnsigned; any other failure seals nothing.
	AgentSign RecordAgentSignFunction
}

// Sidecar.SignProvenance's shape: an agent's subkey signing sealed provenance under one of the provenance purposes,
// answered with the certificate a reader checks it under (identity_agent.go).
type RecordAgentSignFunction func(agentId Id, purpose string, message []byte) (*AgentProvenanceSignature, error)

// RecordAgentSignFunction for an entry of entryTimeMillis: a certificate that doesn't cover that time signs nothing,
// since every reader would find the entry invalid and raise an alarm (QD-159).
type RecordAgentEntrySignFunction func(agentId Id, purpose string, message []byte, entryTimeMillis int64) (*AgentProvenanceSignature, error)

// A version-3 entry's sealed plaintext around body: the AgentSignedBody's bytes before and after it, the agent's
// subkey having signed log_id || entry_id || SHA-256(body), which body streams through a chunk at a time, so it is
// never whole here (record_agent_body.go sets it; owner decision 815's follow-up 17). False with no error where this
// daemon signs nothing more for the agent, whose entry then seals version 1. Nil on a leg that links no agent
// provenance, the ios_extension legs, where every entry seals version 1.
var recordAgentBodySealer func(sign RecordAgentSignFunction, agentId Id, logId Id, entryId Id, body BlobSource) (*recordAgentFraming, bool, error)

// An AgentSignedBody's bytes around its body, field 1, as proto.Marshal writes the message deterministically: before
// it, its tag and length; after it, agent_id, key_id, signature and agent_cert, each where set. A body of any size
// goes between them as a view, never copied (owner decision 815).
type recordAgentFraming struct {
	before []byte
	after  []byte
}

// The AgentSignedBody of body, in memory: for a body held whole already.
func (self *recordAgentFraming) around(body []byte) []byte {
	signedBody := make([]byte, 0, len(self.before)+len(body)+len(self.after))
	signedBody = append(signedBody, self.before...)
	signedBody = append(signedBody, body...)
	return append(signedBody, self.after...)
}

// The AgentSignedBody of body as a view of it.
func (self *recordAgentFraming) aroundSource(body BlobSource) BlobSource {
	return BlobConcat(BlobOf(self.before), body, BlobOf(self.after))
}

// Whether version seals an AgentSignedBody: 2 or 3.
func recordEntryVersionAgentSigned(version uint32) bool {
	return version == recordEntryVersionAgent || version == recordEntryVersionAgentHash
}

// What RecordSeal needs of its sidecar.
type RecordSealEnv struct {
	// The record component's chain store, whose writer this sidecar is.
	Chain *RecordChainStore
	// Sidecar.Sign: the identity key signs every header, purpose record-entry, SIGNED_RECORD_HEADER (§6.9).
	Sign func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error)
	// crypto/rand's reader when nil. A test fixes it to seal golden entries: an entry draws, in order, its entry_id
	// (16 bytes), key (32), salt (32) and nonce (24).
	Random io.Reader
	// A multi-log capture stages its entries together before installing their signed chains.
	stage func(logId Id, build func(uint64, [sha256.Size]byte) (*RecordSealedEntry, error)) (*RecordSealedEntry, error)
	// Where an entry goes, a body from a source among them, in place of an append of its own that waits for its sync:
	// the writer's (record_capture.go), which lets its locks go first. Nil appends and waits.
	append func(logId Id, build func(uint64, [sha256.Size]byte) (*RecordSealedEntry, error)) (*RecordSealedEntry, error)
}

// One entry sealed, signed and journaled (RECORD.md section 5.3), which the writer pushes or deposits as it is. A
// retry sends these bytes again, and nothing signs the entry a second time (D-MCP-10); only a rebuilt push's slot id
// and key index, which lie outside the signed header, may differ (§16.8).
type RecordSealedEntry struct {
	LogId   Id
	EntryId Id
	Seq     uint64
	// RFC 9162's leaf over the header's stored bytes: the chain's next prev_sha256, and the entry's leaf in M6's log.
	Leaf [sha256.Size]byte
	// The header's Signed, as marshaled once at signing and stored since.
	Signed []byte
	// 24 nonce bytes || XChaCha20-Poly1305 of the body under Key.
	SealedBody []byte
	// The slot row's halves, secrets: wrapped before they leave the daemon, and cleared once the entry is pushed or
	// deposited.
	Key  []byte
	Salt []byte
	// RecordSealArgs.CaptureId, as the journal kept it.
	CaptureId []byte
	// RecordEntry.version: 3 for an agent-signed body, which this writer seals, 2 for one an earlier writer sealed,
	// else 1, which 0 reads as.
	Version uint32
	// The kind files its body apart (RecordKind.BodyApart): EntryBytes leaves sealed_body out and sets body_apart, and
	// BodyBytes is the body's own file.
	BodyApart bool
	// an agent-signed entry's sealed plaintext held whole, the AgentSignedBody its commitment covers, from its seal
	// until the writer has taken what a copy of it opens by; never journaled apart from the sealed body, and nil for a
	// body sealed from a source, which no copy carries
	agentBody []byte
	// a sealed body past 1 MiB in its own file, its journal record's or a held body's, in place of SealedBody, which is
	// then nil (owner decision 815)
	bodyFile *recordBodyFile
	// the append an entry in the writer's queue is not yet durable by, under the writer's stateLock: nil once it is,
	// and no plan takes one before (record_batch.go)
	appending *recordChainAppend
}

// A sealed body in its own file of the record's store rather than in memory (owner decision 815): its name, and the
// size and SHA-256 it is held to when read back.
type recordBodyFile struct {
	name      string
	byteCount int64
	sha256    []byte
}

// The sealed body's size, in memory or in its file.
func (self *RecordSealedEntry) sealedBodyByteCount() int64 {
	if self.bodyFile != nil {
		return self.bodyFile.byteCount
	}
	return int64(len(self.SealedBody))
}

// A file's bytes read back into a blob of store's under budget, a chunk at a time, which the caller closes, held to the
// size and SHA-256 the file was written with: ErrRecordChainCorrupt for one that is not.
func recordReadFileBlob(store SidecarStore, budget *BlobBudget, file *recordBodyFile) (*Blob, error) {
	return recordReadFileBlobFrom(store, store, budget, file)
}

// recordReadFileBlob for a file of another store than the blob's.
func recordReadFileBlobFrom(source SidecarStore, store SidecarStore, budget *BlobBudget, file *recordBodyFile) (*Blob, error) {
	reader, err := source.Open(file.name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	digest := sha256.New()
	blob, err := CopyToBlob(store, budget, io.TeeReader(reader, digest), file.byteCount)
	if errors.Is(err, ErrBlobTooLarge) {
		return nil, fmt.Errorf("%w: %s past its size", ErrRecordChainCorrupt, file.name)
	}
	if err != nil {
		return nil, err
	}
	if blob.Size() != file.byteCount || !bytes.Equal(digest.Sum(nil), file.sha256) {
		blob.Close()
		return nil, fmt.Errorf("%w: %s is not what was written", ErrRecordChainCorrupt, file.name)
	}
	return blob, nil
}

// Copies file to name in store, a chunk at a time, durably, held to its size and SHA-256 as it goes: the copy's file.
func recordCopyFile(store SidecarStore, file *recordBodyFile, name string) (*recordBodyFile, error) {
	reader, err := store.Open(file.name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	writer, err := store.Create(name)
	if err != nil {
		return nil, err
	}
	defer writer.Close()
	digest := sha256.New()
	copied, err := io.Copy(io.MultiWriter(writer, digest), io.LimitReader(reader, file.byteCount+1))
	if err != nil {
		return nil, err
	}
	if copied != file.byteCount || !bytes.Equal(digest.Sum(nil), file.sha256) {
		return nil, fmt.Errorf("%w: %s is not what was written", ErrRecordChainCorrupt, file.name)
	}
	if err := writer.Commit(); err != nil {
		return nil, err
	}
	return &recordBodyFile{name: name, byteCount: file.byteCount, sha256: bytes.Clone(file.sha256)}, nil
}

// The stored header, parsed from the entry's Signed with the bytes its leaf and signature cover.
func (self *RecordSealedEntry) Header() (*StoredRecordHeader, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.Signed, signed); err != nil {
		return nil, fmt.Errorf("%w: header's Signed: %v", ErrRecordStoredInvalid, err)
	}
	return ParseStoredRecordHeader(signed.GetBody())
}

// The entry's slot row at keyIndex of its push's slot object: key || salt, before the binding wraps it under fek_g.
// A copy.
func (self *RecordSealedEntry) SlotRow(keyIndex uint32) *RecordSlotRow {
	row := make([]byte, 0, RecordSlotRowByteCount)
	row = append(row, self.Key...)
	return &RecordSlotRow{KeyIndex: keyIndex, Row: append(row, self.Salt...)}
}

// The RecordEntry's bytes for a stream file: the stored Signed and sealed_body, its version, and the slot row's place,
// slotId nil and keyIndex 0 for a deposit, where the ingester re-slots it (RECORD.md section 5.4). The same arguments
// give the same bytes, however protobuf comes to encode, so a retried push carries exactly what it carried before. A
// body-apart entry's, at e/<n>, leaves sealed_body out and sets body_apart, its body going to s/<n> (BodyBytes); a
// deposit's carries the entry whole.
func (self *RecordSealedEntry) EntryBytes(slotId *Id, keyIndex uint32) []byte {
	return self.entryBytes(slotId, keyIndex, self.BodyApart && slotId != nil)
}

// The sealed body alone, for a body-apart entry's s/<n> file.
func (self *RecordSealedEntry) BodyBytes() []byte {
	return self.SealedBody
}

// EntryBytes' encoding, the body inline or apart.
func (self *RecordSealedEntry) entryBytes(slotId *Id, keyIndex uint32, apart bool) []byte {
	return self.entryBytesWith(slotId, keyIndex, apart, self.SealedBody)
}

// entryBytes with sealedBody inline: a body journaled in its own file goes inline only so, read back whole, which a
// deposit alone does.
func (self *RecordSealedEntry) entryBytesWith(slotId *Id, keyIndex uint32, apart bool, sealedBody []byte) []byte {
	entry := make([]byte, 0, len(self.Signed)+len(sealedBody)+48)
	entry = protowire.AppendTag(entry, recordEntryHeaderField, protowire.BytesType)
	entry = protowire.AppendBytes(entry, self.Signed)
	if !apart {
		entry = protowire.AppendTag(entry, recordEntrySealedBodyField, protowire.BytesType)
		entry = protowire.AppendBytes(entry, sealedBody)
	}
	if slotId != nil {
		entry = protowire.AppendTag(entry, recordEntryKeySlotIdField, protowire.BytesType)
		entry = protowire.AppendBytes(entry, slotId[:])
	}
	entry = protowire.AppendTag(entry, recordEntryVersionField, protowire.VarintType)
	entry = protowire.AppendVarint(entry, uint64(max(self.Version, recordEntryVersion)))
	if keyIndex != 0 {
		entry = protowire.AppendTag(entry, recordEntryKeyIndexField, protowire.VarintType)
		entry = protowire.AppendVarint(entry, uint64(keyIndex))
	}
	if apart {
		entry = protowire.AppendTag(entry, recordEntryBodyApartField, protowire.VarintType)
		entry = protowire.AppendVarint(entry, 1)
	}
	return entry
}

// The entry as one RecordDeposit of a deposit batch: its RecordEntry with no slot, and the key and salt the ingester
// re-slots (RECORD.md section 5.4). Copies.
func (self *RecordSealedEntry) Deposit() *protocol.RecordDeposit {
	return &protocol.RecordDeposit{
		Entry: self.EntryBytes(nil, 0),
		Key:   bytes.Clone(self.Key),
		Salt:  bytes.Clone(self.Salt),
	}
}

// The entry's bytes in a deposit batch around its sealed body of sealedBodyByteCount bytes, as proto.Marshal writes a
// RecordDepositBatch of its Deposit deterministically (owner decision 815): before the body, the batch's entries tag
// and length, the deposit's entry tag and length, then the entry's header and sealed_body tag and length as
// EntryBytes writes them for a deposit; after it, the entry's version, then the deposit's key and salt. So a sealed
// body goes between them as a view, the batch the bytes Deposit marshals. Copies of the key and salt, which the caller
// wipes.
func (self *RecordSealedEntry) depositFraming(sealedBodyByteCount int64) ([]byte, []byte) {
	entryBefore := protowire.AppendTag(nil, recordEntryHeaderField, protowire.BytesType)
	entryBefore = protowire.AppendBytes(entryBefore, self.Signed)
	entryBefore = protowire.AppendTag(entryBefore, recordEntrySealedBodyField, protowire.BytesType)
	entryBefore = protowire.AppendVarint(entryBefore, uint64(sealedBodyByteCount))
	entryAfter := protowire.AppendTag(nil, recordEntryVersionField, protowire.VarintType)
	entryAfter = protowire.AppendVarint(entryAfter, uint64(max(self.Version, recordEntryVersion)))
	entryByteCount := int64(len(entryBefore)) + sealedBodyByteCount + int64(len(entryAfter))
	depositAfter := protowire.AppendTag(nil, recordDepositKeyField, protowire.BytesType)
	depositAfter = protowire.AppendBytes(depositAfter, self.Key)
	depositAfter = protowire.AppendTag(depositAfter, recordDepositSaltField, protowire.BytesType)
	depositAfter = protowire.AppendBytes(depositAfter, self.Salt)
	depositByteCount := int64(protowire.SizeTag(recordDepositEntryField)+protowire.SizeVarint(uint64(entryByteCount))) + entryByteCount +
		int64(len(depositAfter))
	before := protowire.AppendTag(nil, recordDepositBatchEntriesField, protowire.BytesType)
	before = protowire.AppendVarint(before, uint64(depositByteCount))
	before = protowire.AppendTag(before, recordDepositEntryField, protowire.BytesType)
	before = protowire.AppendVarint(before, uint64(entryByteCount))
	before = append(before, entryBefore...)
	after := append(entryAfter, depositAfter...)
	clear(depositAfter)
	return before, after
}

// Wipes the key and salt. The signed header and sealed body stay, since they are what a retry sends.
func (self *RecordSealedEntry) Clear() {
	clear(self.Key)
	clear(self.Salt)
	self.Key = nil
	self.Salt = nil
}

// "urnetwork-sidecar-v1/record-seal" || log_id || entry_id, both 16 bytes, so the concatenation is unambiguous.
func recordSealAad(logId []byte, entryId []byte) []byte {
	aad := make([]byte, 0, len(recordSealDomain)+len(logId)+len(entryId))
	aad = append(aad, recordSealDomain...)
	aad = append(aad, logId...)
	return append(aad, entryId...)
}

// The rules a header and body hold before anything is drawn: a kind a v1 writer may write, a source and agent source
// section 6.2 names, ids, hashes and content refs at their lengths, a capture time, and the kind's one body message.
func (self *RecordSealArgs) check() error {
	if self.LogId == (Id{}) {
		return fmt.Errorf("%w: no log", ErrRecordSealInvalid)
	}
	if !self.Kind.Writable() {
		return fmt.Errorf("%w: kind %d is not one a v1 writer writes", ErrRecordSealInvalid, uint32(self.Kind))
	}
	if !self.Source.Known() || self.Source == RecordSourceUnknown {
		return fmt.Errorf("%w: source %d", ErrRecordSealInvalid, uint32(self.Source))
	}
	if !self.AgentSource.Known() {
		return fmt.Errorf("%w: agent source %d", ErrRecordSealInvalid, uint32(self.AgentSource))
	}
	if (self.AgentId == nil) != (self.AgentSource == RecordAgentSourceNone) {
		return fmt.Errorf("%w: agent source %s with agent id set %t", ErrRecordSealInvalid, self.AgentSource, self.AgentId != nil)
	}
	if len(self.ActionId) != 0 && len(self.ActionId) != recordHashByteCount {
		return fmt.Errorf("%w: action_id of %d bytes", ErrRecordSealInvalid, len(self.ActionId))
	}
	if len(self.GrantId) != 0 && len(self.GrantId) != recordHashByteCount {
		return fmt.Errorf("%w: grant_id of %d bytes", ErrRecordSealInvalid, len(self.GrantId))
	}
	if self.TimeMillis <= 0 {
		return fmt.Errorf("%w: no capture time", ErrRecordSealInvalid)
	}
	for _, content := range self.Content {
		if content == nil || len(content.GetRepoId()) != recordIdByteCount || len(content.GetObjectId()) != recordIdByteCount ||
			len(content.GetCommitment()) != recordHashByteCount {
			return fmt.Errorf("%w: a content ref whose ids or commitment are not their lengths", ErrRecordSealInvalid)
		}
	}
	bodies := 0
	for _, given := range []bool{self.Body != nil, self.StoredBody != nil, self.BodySource != nil} {
		if given {
			bodies += 1
		}
	}
	if bodies != 1 {
		return fmt.Errorf("%w: a body, either as a message, as stored or from a source", ErrRecordSealInvalid)
	}
	if self.BodySource != nil {
		// a source is a body-apart kind's, built by the writer, and parsed by no one here, so it is never read whole
		if !self.Kind.BodyApart() {
			return fmt.Errorf("%w: a body from a source for %s, which files its body inline", ErrRecordSealInvalid, self.Kind)
		}
		return nil
	}
	wantBody, _ := self.Kind.NewBody()
	body := self.Body
	if self.StoredBody != nil {
		if err := proto.Unmarshal(self.StoredBody, wantBody); err != nil {
			return fmt.Errorf("%w: a stored body that is no %s: %v", ErrRecordSealInvalid, proto.MessageName(wantBody), err)
		}
		body = wantBody
	}
	if proto.MessageName(body) != proto.MessageName(wantBody) {
		return fmt.Errorf("%w: kind %s takes %s, not %s", ErrRecordSealInvalid, self.Kind, proto.MessageName(wantBody), proto.MessageName(body))
	}
	if _, signedType, ok := self.Kind.NewSignedBody(); ok {
		signed, _ := body.(*bridge.Signed)
		if signed == nil || signed.GetType() != uint32(signedType) {
			return fmt.Errorf("%w: kind %s takes a Signed of type %#x", ErrRecordSealInvalid, self.Kind, int32(signedType))
		}
	}
	return nil
}

// The header the args and the chain's (seq, prev_sha256) make, marshaled once.
func (self *RecordSealArgs) header(entryId Id, writerSidecarId Id, seq uint64, prev [sha256.Size]byte, commitment [sha256.Size]byte) ([]byte, error) {
	header := &protocol.RecordHeader{
		EntryId:         entryId.Bytes(),
		LogId:           self.LogId.Bytes(),
		WriterSidecarId: writerSidecarId.Bytes(),
		Seq:             seq,
		PrevSha256:      bytes.Clone(prev[:]),
		ActionId:        bytes.Clone(self.ActionId),
		Kind:            uint32(self.Kind),
		TimeMillis:      self.TimeMillis,
		Source:          uint32(self.Source),
		Tainted:         self.Tainted,
		BodyCommitment:  bytes.Clone(commitment[:]),
		PolicyVersion:   self.PolicyVersion,
		GrantId:         bytes.Clone(self.GrantId),
		AgentSource:     uint32(self.AgentSource),
	}
	if self.AgentId != nil {
		header.AgentId = self.AgentId.Bytes()
	}
	if self.RunId != nil {
		header.RunId = self.RunId.Bytes()
	}
	for _, content := range self.Content {
		header.Content = append(header.Content, proto.CloneOf(content))
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(header)
}

// Seals args as the next entry of its log's chain, in RECORD.md section 5.3's order, and returns it once its journal
// record is fsynced, before it can leave the daemon. A refusal before signing draws, signs and journals nothing; a
// failure to sign or journal leaves the chain where it was, so the draft takes that seq again and no seq is burned.
// While the daemon is locked, Sign answers ErrSidecarStoreLocked and the writer spools (§16.7).
func RecordSeal(env *RecordSealEnv, args *RecordSealArgs) (*RecordSealedEntry, error) {
	if env == nil || env.Chain == nil || env.Sign == nil {
		return nil, fmt.Errorf("%w: no chain or signer", ErrRecordSealInvalid)
	}
	if args == nil {
		return nil, fmt.Errorf("%w: no entry", ErrRecordSealInvalid)
	}
	if err := args.check(); err != nil {
		return nil, err
	}
	source := args.BodySource
	var body []byte
	switch {
	case args.StoredBody != nil:
		body = bytes.Clone(args.StoredBody)
	case args.Body != nil:
		marshaled, err := proto.MarshalOptions{Deterministic: true}.Marshal(args.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: body: %v", ErrRecordSealInvalid, err)
		}
		body = marshaled
	}

	random := env.Random
	if random == nil {
		random = cryptorand.Reader
	}
	var entryId Id
	key := make([]byte, RecordKeyByteCount)
	salt := make([]byte, RecordSaltByteCount)
	nonce := make([]byte, RecordSealNonceByteCount)
	for _, draw := range [][]byte{entryId[:], key, salt, nonce} {
		if _, err := io.ReadFull(random, draw); err != nil {
			return nil, fmt.Errorf("record seal: draw: %w", err)
		}
	}
	testHookSecret("record_entry_key", key)
	testHookSecret("record_entry_salt", salt)

	// version 3: the agent's subkey signs inside the body, over its SHA-256, and what is committed to and sealed is the
	// AgentSignedBody holding it; a body from a source streams through the hash, then through the seal as a view
	// inside its framing, and is never whole (owner decision 815's follow-up 17; D-RECORD-17)
	version := uint32(recordEntryVersion)
	var agentBody []byte
	if args.AgentSign != nil && args.AgentId != nil && recordAgentBodySealer != nil {
		signing := source
		if signing == nil {
			signing = BlobOf(body)
		}
		framing, signed, err := recordAgentBodySealer(args.AgentSign, *args.AgentId, args.LogId, entryId, signing)
		if err != nil {
			return nil, fmt.Errorf("record seal: agent provenance: %w", err)
		}
		if signed {
			version = recordEntryVersionAgentHash
			if source != nil {
				source = framing.aroundSource(source)
			} else {
				agentBody = framing.around(body)
				body = agentBody
			}
		}
	}

	writerSidecarId := env.Chain.WriterSidecarId()
	// the header on its commitment, signed: the leaf and the Signed as stored
	signHeader := func(seq uint64, prev [sha256.Size]byte, commitment [sha256.Size]byte) ([]byte, []byte, error) {
		headerBytes, err := args.header(entryId, writerSidecarId, seq, prev, commitment)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: header: %v", ErrRecordSealInvalid, err)
		}
		// what every reader parses first, so a header it would refuse never reaches the signer
		if _, err := ParseStoredRecordHeader(headerBytes); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrRecordSealInvalid, err)
		}
		// nil: only the identity key signs a header, whatever agent filed the entry (§6.9)
		signed, err := env.Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, headerBytes, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("record seal: sign: %w", err)
		}
		if signed.GetType() != uint32(bridge.SignedType_SIGNED_RECORD_HEADER) || !bytes.Equal(signed.GetBody(), headerBytes) ||
			!bytes.Equal(signed.GetSignerId(), writerSidecarId[:]) {
			// a reader refuses a header whose signer is not its writer, so such an entry must never go out
			return nil, nil, fmt.Errorf("%w: the signer did not sign this header as its writer", ErrRecordSealInvalid)
		}
		signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			return nil, nil, fmt.Errorf("record seal: %w", err)
		}
		return headerBytes, signedBytes, nil
	}
	sealed := func(seq uint64, headerBytes []byte, signedBytes []byte) *RecordSealedEntry {
		return &RecordSealedEntry{
			LogId:     args.LogId,
			EntryId:   entryId,
			Seq:       seq,
			Leaf:      RecordLeafHash(headerBytes),
			Signed:    signedBytes,
			Key:       key,
			Salt:      salt,
			CaptureId: bytes.Clone(args.CaptureId),
			Version:   version,
			BodyApart: args.Kind.BodyApart(),
			agentBody: agentBody,
		}
	}

	appendEntry := env.Chain.append
	if env.append != nil {
		appendEntry = env.append
	}
	if source != nil {
		// once the seq is known, the sealed body goes to its journal file and the header commits to what streamed by
		if env.stage != nil {
			return nil, fmt.Errorf("%w: a body from a source seals into one log's journal alone", ErrRecordSealInvalid)
		}
		return appendEntry(args.LogId, func(seq uint64, prev [sha256.Size]byte) (*RecordSealedEntry, error) {
			name := recordJournalBodyName(args.LogId, seq)
			file, commitment, err := recordSealBody(env.Chain.store, name, source, key, salt, nonce, recordSealAad(args.LogId[:], entryId[:]))
			if err != nil {
				return nil, err
			}
			headerBytes, signedBytes, err := signHeader(seq, prev, commitment)
			if err != nil {
				// the seq goes again, and its file with it
				if removeErr := env.Chain.store.Remove(name); removeErr != nil {
					err = errors.Join(err, removeErr)
				}
				return nil, err
			}
			entry := sealed(seq, headerBytes, signedBytes)
			entry.bodyFile = file
			return entry, nil
		})
	}

	commitment, err := RecordBodyCommitment(salt, body)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("record seal: %w", err)
	}
	sealedBody := aead.Seal(nonce, nonce, body, recordSealAad(args.LogId[:], entryId[:]))

	if env.stage != nil {
		appendEntry = env.stage
	}
	return appendEntry(args.LogId, func(seq uint64, prev [sha256.Size]byte) (*RecordSealedEntry, error) {
		headerBytes, signedBytes, err := signHeader(seq, prev, commitment)
		if err != nil {
			return nil, err
		}
		entry := sealed(seq, headerBytes, signedBytes)
		entry.SealedBody = sealedBody
		return entry, nil
	})
}

// RecordSeal's body step for a body read from source a chunk at a time (owner decision 815): nonce || XChaCha20-Poly1305
// ciphertext || tag written to name in store, durably, and body_commitment hashed as the plaintext streams by, x/crypto's
// seal taken apart as recordOpenCheck takes its open (the file header): ChaCha20 under the key and the 24-byte nonce,
// its first block's first 32 bytes the Poly1305 key, the rest XORed into the plaintext, and the tag over the aad and
// the ciphertext, each padded to 16 bytes, then both lengths, little-endian. The file, with its size and SHA-256, and
// the commitment come back; nothing of the body is kept.
func recordSealBody(store SidecarStore, name string, source BlobSource, key []byte, salt []byte, nonce []byte, aad []byte) (*recordBodyFile, [sha256.Size]byte, error) {
	var commitment [sha256.Size]byte
	size := source.Size()
	if size < 0 || recordSealMessageMaxByteCount-poly1305.TagSize < size {
		return nil, commitment, fmt.Errorf("%w: a body of %d bytes", ErrRecordSealInvalid, size)
	}
	if len(salt) != RecordSaltByteCount {
		return nil, commitment, fmt.Errorf("%w: a salt of %d bytes", ErrRecordSealInvalid, len(salt))
	}
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, commitment, fmt.Errorf("record seal: %w", err)
	}
	var macKey [32]byte
	stream.XORKeyStream(macKey[:], macKey[:])
	stream.SetCounter(1)
	mac := poly1305.New(&macKey)
	clear(macKey[:])
	var padding [16]byte
	mac.Write(aad)
	mac.Write(padding[:(16-len(aad)%16)%16])
	hash := sha256.New()
	hash.Write([]byte(recordBodyCommitmentDomain))
	hash.Write(salt)
	writer, err := store.Create(name)
	if err != nil {
		return nil, commitment, err
	}
	defer writer.Close()
	digest := sha256.New()
	out := io.MultiWriter(writer, digest)
	if _, err := out.Write(nonce); err != nil {
		return nil, commitment, err
	}
	reader := NewBlobReader(source)
	defer reader.Close()
	chunk := make([]byte, blobChunkByteCount)
	defer clear(chunk)
	for at := int64(0); at < size; {
		part := chunk[:min(int64(len(chunk)), size-at)]
		if err := recordReadFull(reader, part, at); err != nil {
			return nil, commitment, err
		}
		hash.Write(part)
		stream.XORKeyStream(part, part)
		mac.Write(part)
		if _, err := out.Write(part); err != nil {
			return nil, commitment, err
		}
		at += int64(len(part))
	}
	mac.Write(padding[:(16-size%16)%16])
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lengths[8:], uint64(size))
	mac.Write(lengths[:])
	if _, err := out.Write(mac.Sum(nil)); err != nil {
		return nil, commitment, err
	}
	if err := writer.Commit(); err != nil {
		return nil, commitment, err
	}
	hash.Sum(commitment[:0])
	file := &recordBodyFile{name: name, byteCount: RecordSealNonceByteCount + size + poly1305.TagSize, sha256: digest.Sum(nil)}
	return file, commitment, nil
}

// Opens an entry's sealed_body with its slot row's key and salt, from a slot the binding unwrapped or a deposit: the
// AEAD under the verified header's log_id and entry_id, then body_commitment recomputed over the opened bytes and
// held to the header's. Returns the body as stored, which the reader parses as its kind's one message keeping these
// bytes (RECORD.md section 5.5's kind step). ErrRecordBodyInvalid for a body that does not open or does not commit;
// the header stands either way. The caller verifies the header's signature first.
func RecordOpen(header *StoredRecordHeader, sealedBody []byte, key []byte, salt []byte) ([]byte, error) {
	if header == nil || header.Header == nil {
		return nil, fmt.Errorf("%w: no header", ErrRecordBodyInvalid)
	}
	if len(key) != RecordKeyByteCount || len(salt) != RecordSaltByteCount {
		return nil, fmt.Errorf("%w: a key of %d bytes and a salt of %d", ErrRecordBodyInvalid, len(key), len(salt))
	}
	testHookSecret("record_entry_key", key)
	testHookSecret("record_entry_salt", salt)
	if len(sealedBody) < RecordSealNonceByteCount+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("%w: a sealed body of %d bytes", ErrRecordBodyInvalid, len(sealedBody))
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordBodyInvalid, err)
	}
	nonce := sealedBody[:RecordSealNonceByteCount]
	aad := recordSealAad(header.Header.GetLogId(), header.Header.GetEntryId())
	body, err := aead.Open(nil, nonce, sealedBody[RecordSealNonceByteCount:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: it does not open", ErrRecordBodyInvalid)
	}
	commitment, err := RecordBodyCommitment(salt, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordBodyInvalid, err)
	}
	if !bytes.Equal(commitment[:], header.Header.GetBodyCommitment()) {
		return nil, fmt.Errorf("%w: its commitment is not the header's", ErrRecordBodyInvalid)
	}
	return body, nil
}

// RecordOpen's checks of a sealed body read as it streams by, a stored chunk at a time, keeping none of it: an
// ingester's (section 5.4's body step). The AEAD is x/crypto's open taken apart (the file header): ChaCha20 under
// the key and the 24-byte nonce, its first block's first 32 bytes the Poly1305 key, the tag over the aad and the
// ciphertext, each padded to 16 bytes, then both lengths, little-endian; the plaintext, the rest of the stream XORed
// into the ciphertext, only feeds body_commitment's hash. The body passes once the tag and the commitment both hold.
// ErrRecordBodyInvalid as RecordOpen's; a read that fails, as itself.
func recordOpenCheck(header *StoredRecordHeader, sealedBody BlobSource, key []byte, salt []byte) error {
	if header == nil || header.Header == nil {
		return fmt.Errorf("%w: no header", ErrRecordBodyInvalid)
	}
	if len(key) != RecordKeyByteCount || len(salt) != RecordSaltByteCount {
		return fmt.Errorf("%w: a key of %d bytes and a salt of %d", ErrRecordBodyInvalid, len(key), len(salt))
	}
	testHookSecret("record_entry_key", key)
	testHookSecret("record_entry_salt", salt)
	size := sealedBody.Size()
	if size < RecordSealNonceByteCount+chacha20poly1305.Overhead || recordSealMessageMaxByteCount < size-RecordSealNonceByteCount {
		return fmt.Errorf("%w: a sealed body of %d bytes", ErrRecordBodyInvalid, size)
	}
	reader := NewBlobReader(sealedBody)
	defer reader.Close()
	nonce := make([]byte, RecordSealNonceByteCount)
	if err := recordReadFull(reader, nonce, 0); err != nil {
		return err
	}
	tag := make([]byte, poly1305.TagSize)
	if err := recordReadFull(reader, tag, size-poly1305.TagSize); err != nil {
		return err
	}
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRecordBodyInvalid, err)
	}
	var macKey [32]byte
	stream.XORKeyStream(macKey[:], macKey[:])
	stream.SetCounter(1)
	mac := poly1305.New(&macKey)
	clear(macKey[:])
	var padding [16]byte
	aad := recordSealAad(header.Header.GetLogId(), header.Header.GetEntryId())
	mac.Write(aad)
	mac.Write(padding[:(16-len(aad)%16)%16])
	commitment := sha256.New()
	commitment.Write([]byte(recordBodyCommitmentDomain))
	commitment.Write(salt)
	ciphertextByteCount := size - RecordSealNonceByteCount - poly1305.TagSize
	chunk := make([]byte, blobChunkByteCount)
	defer clear(chunk)
	for at := int64(0); at < ciphertextByteCount; {
		part := chunk[:min(int64(len(chunk)), ciphertextByteCount-at)]
		if err := recordReadFull(reader, part, RecordSealNonceByteCount+at); err != nil {
			return err
		}
		mac.Write(part)
		stream.XORKeyStream(part, part)
		commitment.Write(part)
		at += int64(len(part))
	}
	mac.Write(padding[:(16-ciphertextByteCount%16)%16])
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lengths[8:], uint64(ciphertextByteCount))
	mac.Write(lengths[:])
	if !mac.Verify(tag) {
		return fmt.Errorf("%w: it does not open", ErrRecordBodyInvalid)
	}
	if !bytes.Equal(commitment.Sum(nil), header.Header.GetBodyCommitment()) {
		return fmt.Errorf("%w: its commitment is not the header's", ErrRecordBodyInvalid)
	}
	return nil
}

// key || salt as one slot row's plaintext, for a binding to wrap. Copies.
func RecordSlotRowJoin(key []byte, salt []byte) ([]byte, error) {
	if len(key) != RecordKeyByteCount || len(salt) != RecordSaltByteCount {
		return nil, fmt.Errorf("%w: a key of %d bytes and a salt of %d", ErrRecordStoredInvalid, len(key), len(salt))
	}
	row := make([]byte, 0, RecordSlotRowByteCount)
	row = append(row, key...)
	return append(row, salt...), nil
}

// The key and salt of a slot row the binding unwrapped: the record's own unwrap of an entry's keys, where the privacy
// harness learns them on a reader. Copies.
func RecordSlotRowSplit(row []byte) (key []byte, salt []byte, err error) {
	if len(row) != RecordSlotRowByteCount {
		return nil, nil, fmt.Errorf("%w: a slot row of %d bytes", ErrRecordStoredInvalid, len(row))
	}
	key = bytes.Clone(row[:RecordKeyByteCount])
	salt = bytes.Clone(row[RecordKeyByteCount:])
	testHookSecret("record_entry_key", key)
	testHookSecret("record_entry_salt", salt)
	return key, salt, nil
}
