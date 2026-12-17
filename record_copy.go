// RECORD.md section 4.2's copies row and section 6.4's CopyBody, on every leg (RECORD-M6-01): what an author keeps of
// each entry its sidecar deposits to the team record, so a team-record erasure, which destroys T's key, does not reach
// the author's own account of it (section 8; §16.8's "authors keep copies").
//
//	copy      one entry of kind copy in the author's vault, sealed under its own key like any entry, whose body is a
//	          CopyBody of Openings: T's entry's header, its whole Signed as stored, with the salt and body that open
//	          its body_commitment; the requester's record of a directory decision is the same form
//	          (plan-RECORD-small-readings #6), and its writer fills it from the decision entries it read
//	caps      at most 64 Openings (section 6.4); an Opening's salt is 32 bytes, or empty with an empty body, the header
//	          alone
//	verify    VerifyRecordOpening holds an Opening to its header: the Signed parses as a record header, and the salt
//	          and body recompute its commitment; the header's signature is a reader's to check against its writer's
//	          key at the header's pin, as for any entry (RECORD.md section 5.5)
//	version   an Opening states the RecordEntry.version of the entry it was made from, an absent one reading 1
//	          (QD-864), so its reader knows what the bytes that open the commitment are: the kind's own message at 1,
//	          and at 2 and 3 the AgentSignedBody holding it, whose agent signature the version says how to check
//	          (RECORD.md section 5.3's agent key row; D-RECORD-17). An opener writes it only above 1, so a version-1
//	          Opening is the bytes it always was. It is the opener's word, which nothing signs: the commitment binds
//	          the body whatever it says, and a wrong one only makes the body fail to read as its kind or its agent
//	          signature fail, 3 stated as 2 or 2 as 3 among them. KindBody reads a body by it, and nothing is inferred
//	          from how bytes happen to parse
//
// A copy names T's entry and opens it, so it never leaves the vault for T, and no projection or erasure of T touches it.
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An opened body whose version this build does not read: one after 3, and 2 and 3 on a leg that links no agent
// subkeys.
// The body stands on its commitment and is shown generically, never parsed as its kind.
var ErrRecordOpeningVersion = errors.New("record opening version not read")

// One entry as a copy holds it: its header as stored, and the salt and body that open it.
type RecordOpened struct {
	// The header's Signed as stored.
	SignedBytes []byte
	Header      *StoredRecordHeader
	Salt        []byte
	// The bytes the header's commitment opens with, which Version says how to read. Nil where BodySource holds them.
	Body []byte
	// The same bytes as a source, from VerifyRecordOpeningSource, so a body past the working set is never whole
	// here (owner decision 815's follow-up 17). Nil where Body holds them.
	BodySource BlobSource
	// Opening.version: RecordEntry.version of the entry the opening was made from, 0 and 1 both reading 1. The
	// opener's word, which nothing signs.
	Version uint32
}

// What an Opening states for an entry of version: nothing for 1, so a version-1 Opening stays as it was written
// before the field.
func recordOpeningVersion(version uint32) uint32 {
	if version <= recordEntryVersion {
		return 0
	}
	return version
}

// The kind's own message the opened body holds, read as Version says and never by how the bytes parse (QD-864), with
// what an agent-signed entry's agent signature came to under identityPublicKey, the header's writer's identity key as
// the caller admits it: the AgentCert carries no signature of its own (owner decision 821), so the agent reads
// verified only where the header's double signature verifies under that key, and invalid where it does not; a nil
// settings takes the defaults.
//
//	1      Body is the message, held to its kind's rules as the reader holds an opened body
//	2, 3   Body is an AgentSignedBody, whose body is the message, held the same way, its subkey's signature checked
//	       over the body at 2 and over its SHA-256 at 3, each under its own tag (D-RECORD-17); a signature that does
//	       not verify, one stated at the other version among them, is no error but RecordAgentProvenanceInvalid,
//	       which the caller reports and never attributes
//	other  ErrRecordOpeningVersion, as are 2 and 3 on a leg that links no agent subkeys
//
// ErrRecordBodyInvalid for a header alone, for bytes that are not what the version says, and for a message that
// breaks its kind's rules. The message is the opened entry's own bytes at version 1: a caller copies before it keeps
// them.
func (self *RecordOpened) KindBody(identityPublicKey []byte, settings *SidecarAgentSubkeySettings) ([]byte, RecordAgentProvenance, error) {
	body, provenance, err := self.kindBody(identityPublicKey, settings, nil)
	if err != nil {
		return nil, "", err
	}
	if body == nil {
		return []byte{}, provenance, nil
	}
	if self.Body != nil && self.BodySource == nil {
		// a view of Body, never read again
		opened := body.(*blobSection)
		return self.Body[opened.offset : opened.offset+opened.size], provenance, nil
	}
	whole, err := RecordStreamBytes(body)
	if err != nil {
		return nil, "", err
	}
	return whole, provenance, nil
}

// KindBody as a source, a view of the opened bytes: its version-3 signature's hash and its kind's caps streamed past
// read's ReadBodyByteCount, so a body of any size is held whole neither to check nor to return (owner decision 815's
// follow-up 17; D-RECORD-17). A nil read is the defaults. Errors as KindBody's, and a read that fails, as itself.
func (self *RecordOpened) KindBodySource(identityPublicKey []byte, settings *SidecarAgentSubkeySettings, read *SidecarRecordSettings) (BlobSource, RecordAgentProvenance, error) {
	body, provenance, err := self.kindBody(identityPublicKey, settings, read)
	if err != nil {
		return nil, "", err
	}
	if body == nil {
		body = BlobOf(nil)
	}
	return body, provenance, nil
}

// KindBody's and KindBodySource's reading: the body a section of the opened bytes.
func (self *RecordOpened) kindBody(identityPublicKey []byte, settings *SidecarAgentSubkeySettings, read *SidecarRecordSettings) (BlobSource, RecordAgentProvenance, error) {
	if self.Header == nil || len(self.Salt) == 0 {
		return nil, "", fmt.Errorf("%w: an opening of the header alone holds no body", ErrRecordBodyInvalid)
	}
	if read == nil {
		read = defaultSidecarRecordSettings()
	}
	committed := self.BodySource
	if committed == nil {
		committed = BlobOf(self.Body)
	}
	body := BlobSection(committed, 0, committed.Size())
	var provenance RecordAgentProvenance
	switch version := max(self.Version, recordEntryVersion); {
	case version == recordEntryVersion:
	case recordEntryVersionAgentSigned(version) && recordAgentBodyStreamOpener != nil:
		if settings == nil {
			settings = DefaultSidecarAgentSubkeySettings()
		}
		opened, err := recordAgentBodyStreamOpener(&recordAgentBodyOpenArgs{
			header: self.Header, committed: committed, version: version, settings: settings, read: read,
		})
		if err != nil {
			return nil, "", err
		}
		body, provenance = opened.Body, opened.Provenance
		if provenance == RecordAgentProvenanceVerified && !self.headerSignedBy(identityPublicKey) {
			// only the header's double signature vouches for the certificate, and it does not hold under the key given
			provenance = RecordAgentProvenanceInvalid
		}
	default:
		return nil, "", fmt.Errorf("%w: version %d", ErrRecordOpeningVersion, version)
	}
	var err error
	if body.Size() <= int64(read.ReadBodyByteCount) {
		var whole []byte
		whole, err = RecordStreamBytes(body)
		if err == nil {
			err = RecordBodyValidateStored(self.Header.Kind(), whole)
			clear(whole)
		}
	} else {
		err = recordBodyValidateSource(self.Header.Kind(), body, read)
	}
	if err != nil && (errors.Is(err, ErrRecordBodyOverCap) || errors.Is(err, ErrRecordBodyInvalid)) {
		return nil, "", fmt.Errorf("%w: an opening's version-%d body: %v", ErrRecordBodyInvalid, max(self.Version, recordEntryVersion), err)
	}
	if err != nil {
		return nil, "", err
	}
	return body, provenance, nil
}

// Whether the header's Signed verifies as a record entry's under identityPublicKey, signed by the writer it names:
// what vouches for an AgentCert in its body (owner decision 821). False for no key.
func (self *RecordOpened) headerSignedBy(identityPublicKey []byte) bool {
	if len(identityPublicKey) == 0 {
		return false
	}
	_, signed, err := recordSignedHeader(self.SignedBytes)
	if err != nil || !bytes.Equal(signed.GetSignerId(), self.Header.Header.GetWriterSidecarId()) {
		return false
	}
	return bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, identityPublicKey) == nil
}

// A CopyBody of the entries given, each its sealed entry's Signed with the salt and body it was sealed with, and
// its entry's version where that is above 1.
func NewRecordCopyBody(entries []*RecordOpened) (*protocol.CopyBody, error) {
	if len(entries) == 0 || DefaultRecordBodySettings().CopyEntryCount < len(entries) {
		return nil, fmt.Errorf("%w: a copy of %d entries", ErrRecordBodyOverCap, len(entries))
	}
	body := &protocol.CopyBody{}
	for _, entry := range entries {
		opening := &protocol.Opening{
			Header: bytes.Clone(entry.SignedBytes), Salt: bytes.Clone(entry.Salt), Body: bytes.Clone(entry.Body),
			Version: recordOpeningVersion(entry.Version),
		}
		if _, err := VerifyRecordOpening(opening); err != nil {
			return nil, err
		}
		body.Entries = append(body.Entries, opening)
	}
	return body, nil
}

// VerifyRecordOpening of an Opening's parts with its body as a source: the commitment recomputed a chunk at a time,
// and the RecordOpened's BodySource that source, never copied or read whole (owner decision 815's follow-up 17). A
// header alone is an empty salt and a nil or empty body. The caller keeps body open while it reads the RecordOpened.
func VerifyRecordOpeningSource(header []byte, salt []byte, body BlobSource, version uint32) (*RecordOpened, error) {
	opened, err := recordOpeningHeader(header, version)
	if err != nil {
		return nil, err
	}
	if len(salt) == 0 && (body == nil || body.Size() == 0) {
		return opened, nil
	}
	if len(salt) != recordHashByteCount {
		return nil, fmt.Errorf("%w: an opening's salt of %d bytes", ErrRecordBodyInvalid, len(salt))
	}
	if body == nil {
		body = BlobOf(nil)
	}
	commitment, err := recordBodyCommitmentSource(salt, body)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(commitment, opened.Header.Header.GetBodyCommitment()) {
		return nil, fmt.Errorf("%w: an opening's body does not open its header's commitment", ErrRecordBodyInvalid)
	}
	opened.Salt = bytes.Clone(salt)
	opened.BodySource = body
	return opened, nil
}

// body_commitment of a body read from a source a chunk at a time.
func recordBodyCommitmentSource(salt []byte, body BlobSource) ([]byte, error) {
	if len(salt) != RecordSaltByteCount {
		return nil, fmt.Errorf("%w: a salt of %d bytes", ErrRecordBodyInvalid, len(salt))
	}
	commitment := sha256.New()
	commitment.Write([]byte(recordBodyCommitmentDomain))
	commitment.Write(salt)
	reader := NewBlobReader(body)
	defer reader.Close()
	chunk := make([]byte, blobChunkByteCount)
	size := body.Size()
	for at := int64(0); at < size; {
		part := chunk[:min(int64(len(chunk)), size-at)]
		if err := recordReadFull(reader, part, at); err != nil {
			return nil, err
		}
		commitment.Write(part)
		at += int64(len(part))
	}
	clear(chunk)
	return commitment.Sum(nil), nil
}

// An Opening's header parsed from the Signed as stored, with its version.
func recordOpeningHeader(storedSigned []byte, version uint32) (*RecordOpened, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(storedSigned, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_RECORD_HEADER) {
		return nil, fmt.Errorf("%w: an opening's header is no record header's Signed", ErrRecordBodyInvalid)
	}
	header, err := ParseStoredRecordHeader(signed.GetBody())
	if err != nil {
		return nil, fmt.Errorf("%w: an opening's header: %v", ErrRecordBodyInvalid, err)
	}
	return &RecordOpened{SignedBytes: bytes.Clone(storedSigned), Header: header, Version: max(version, recordEntryVersion)}, nil
}

// The entry an Opening holds: its header parsed from the Signed as stored, and, unless the Opening holds the header
// alone, its salt and body recomputing the header's body_commitment. ErrRecordBodyInvalid otherwise. The version is
// carried as stated, an absent one as 1, and nothing here reads the body by it: KindBody does.
func VerifyRecordOpening(opening *protocol.Opening) (*RecordOpened, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(opening.GetHeader(), signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_RECORD_HEADER) {
		return nil, fmt.Errorf("%w: an opening's header is no record header's Signed", ErrRecordBodyInvalid)
	}
	header, err := ParseStoredRecordHeader(signed.GetBody())
	if err != nil {
		return nil, fmt.Errorf("%w: an opening's header: %v", ErrRecordBodyInvalid, err)
	}
	opened := &RecordOpened{SignedBytes: bytes.Clone(opening.GetHeader()), Header: header, Version: max(opening.GetVersion(), recordEntryVersion)}
	if len(opening.GetSalt()) == 0 && len(opening.GetBody()) == 0 {
		return opened, nil
	}
	if len(opening.GetSalt()) != recordHashByteCount {
		return nil, fmt.Errorf("%w: an opening's salt of %d bytes", ErrRecordBodyInvalid, len(opening.GetSalt()))
	}
	commitment, err := RecordBodyCommitment(opening.GetSalt(), opening.GetBody())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordBodyInvalid, err)
	}
	if !bytes.Equal(commitment[:], header.Header.GetBodyCommitment()) {
		return nil, fmt.Errorf("%w: an opening's body does not open its header's commitment", ErrRecordBodyInvalid)
	}
	opened.Salt = bytes.Clone(opening.GetSalt())
	opened.Body = bytes.Clone(opening.GetBody())
	return opened, nil
}
