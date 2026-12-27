//go:build !ios_extension

// RecordEntry.versions 2 and 3 (RECORD-M6-04; RECORD.md section 5.3's agent key row; §5.5, D-CORE-6, QD-159;
// D-RECORD-17): an entry an agent filed whose sealed plaintext is AgentSignedBody{body, agent_id, key_id, signature,
// agent_cert}, the agent's subkey signing inside the sealed body, never the header. A writer seals version 3; a reader
// takes both (owner decision 815's follow-up 17).
//
//	signed    at 3 the subkey signs "urnetwork-sidecar-v1/record-agent-hash" || 0x00 || log_id || entry_id ||
//	          SHA-256(body), so a body of any size streams through its hash, a chunk at a time, and is held whole
//	          neither to sign nor to check (owner decision 815); at 2, which no writer seals any more, it signed
//	          "urnetwork-sidecar-v1/record-agent" || 0x00 || log_id || entry_id || body, pure Ed25519 over the body
//	          whole. The ids are 16 bytes each, so the signature holds the body to this entry of this log. The two
//	          tags differ because no one signs RecordEntry.version: only the tags keep a version-3 signature from
//	          verifying as a version-2 one over a 32-byte body, and the reverse (D-RECORD-17). The daemon signs on
//	          the agent's behalf and the key never leaves keychain.ur (I-7)
//	sealed    the AgentSignedBody, as proto.Marshal writes it deterministically, is what the entry's key seals and what
//	          body_commitment covers, so a version-1 reader opens it, finds the commitment holding, and shows the body
//	          generically; an Opening, a packet and an export with bodies carry these bytes, since they are what the
//	          commitment opens with. Its framing is written by hand around the body (recordAgentFraming), so a body
//	          from a source goes into the seal as a view and is never copied
//	servers   only the identity key signs what servers store: the header's Signed. The subkey's signature, its key id
//	          and its certificate ride inside the sealed body, so no server sees an agent id, a subkey or that an
//	          entry has one (§6.9, I-4)
//	cert      the AgentCert carries no signature of its own (owner decision 821): the header's double signature covers
//	          it through body_commitment, so a reader takes it only from a header it verified, and a certificate in the
//	          withdrawn Signed form is refused
//	read      the certificate names the sidecar that signed the header and the header's agent, the header's time falls
//	          inside its life, and the subkey's signature verifies as the entry's version says: verified, in that
//	          order (RECORD.md section 5.3's agent cert row). No certificate: agent_asserted, never verified. Anything
//	          else, a body naming another agent than its header or a signature read at the other version among it:
//	          invalid, never attributed, and the reader alarms bad_entry; the body still stands on the writer's own
//	          signature over its commitment
//	writer    a Sidecar's writer seals version 3 for every draft naming an agent, signed for the draft's own time; an
//	          agent whose subkey was revoked here (AgentRevoke), whose certificate doesn't cover that time, an entry
//	          that waited in the spool longer than a day before the subkey was made, or that the signer fails for,
//	          seals version 1, since the capture matters more than the stronger attribution
//
// A compromised daemon's entries from its revocation's since_n on are refused at the reader's right step before any
// body opens (RECORD.md section 5.5), so nothing here reads them unattributed.
//
// Not on the ios_extension legs, which link no agent subkeys: there record_seal.go's and record_reader.go's hooks stay
// nil, every entry seals version 1 and an agent-signed entry reads generically. Package-level functions are safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// AgentSignedBody's field numbers (record.proto), which recordAgentFraming writes around a body by hand.
const (
	recordAgentBodyBodyField      = 1
	recordAgentBodyAgentIdField   = 2
	recordAgentBodyKeyIdField     = 3
	recordAgentBodySignatureField = 4
	recordAgentBodyAgentCertField = 5
)

// Binds the seal's and the reader's hooks for versions 2 and 3, and a Sidecar's own signer for its record's writer.
func init() {
	recordAgentBodySealer = recordAgentBodySeal
	recordAgentBodyOpener = recordAgentBodyOpen
	recordAgentBodyStreamOpener = recordAgentBodyOpenStream
	recordSidecarAgentSigner = func(sidecar *Sidecar) RecordAgentEntrySignFunction {
		return sidecar.signProvenance
	}
}

// What a version-2 entry's subkey signed under AgentProvenancePurposeRecord: log_id || entry_id || body, the ids 16
// bytes each, so the three never run together. Read, never written: a writer seals version 3.
func RecordAgentBodyMessage(logId Id, entryId Id, body []byte) []byte {
	message := make([]byte, 0, len(logId)+len(entryId)+len(body))
	message = append(message, logId[:]...)
	message = append(message, entryId[:]...)
	return append(message, body...)
}

// What a version-3 entry's subkey signs under AgentProvenancePurposeRecordHash: log_id || entry_id || bodySha256, the
// body's SHA-256, 64 bytes in all (D-RECORD-17).
func RecordAgentBodyHashMessage(logId Id, entryId Id, bodySha256 []byte) []byte {
	message := make([]byte, 0, len(logId)+len(entryId)+len(bodySha256))
	message = append(message, logId[:]...)
	message = append(message, entryId[:]...)
	return append(message, bodySha256...)
}

// An AgentSignedBody's framing around a body of bodyByteCount bytes, as proto.Marshal writes the message
// deterministically: each field in number order, an empty one left out.
func newRecordAgentFraming(bodyByteCount int64, agentId []byte, keyId []byte, signature []byte, agentCert []byte) *recordAgentFraming {
	framing := &recordAgentFraming{}
	if 0 < bodyByteCount {
		framing.before = protowire.AppendTag(framing.before, recordAgentBodyBodyField, protowire.BytesType)
		framing.before = protowire.AppendVarint(framing.before, uint64(bodyByteCount))
	}
	for _, field := range []struct {
		number protowire.Number
		value  []byte
	}{
		{number: recordAgentBodyAgentIdField, value: agentId},
		{number: recordAgentBodyKeyIdField, value: keyId},
		{number: recordAgentBodySignatureField, value: signature},
		{number: recordAgentBodyAgentCertField, value: agentCert},
	} {
		if len(field.value) == 0 {
			continue
		}
		framing.after = protowire.AppendTag(framing.after, field.number, protowire.BytesType)
		framing.after = protowire.AppendBytes(framing.after, field.value)
	}
	return framing
}

// A version-3 entry's AgentSignedBody around body, for one entry of one log: body streams through its SHA-256, the
// subkey signs log_id || entry_id || that hash under AgentProvenancePurposeRecordHash, and the framing comes back for
// the seal to put around body as a view, so body is never whole here (owner decision 815's follow-up 17). False with
// no error where the signer signs nothing for the agent now, a revoked subkey or ErrRecordAgentUnsigned, and the
// entry seals version 1.
func recordAgentBodySeal(sign RecordAgentSignFunction, agentId Id, logId Id, entryId Id, body BlobSource) (*recordAgentFraming, bool, error) {
	// a chunk at a time, so body is never whole here; a read that fails is the source's
	bodySha256, err := recordSourceSha256(body)
	if err != nil {
		return nil, false, err
	}
	signature, err := sign(agentId, AgentProvenancePurposeRecordHash, RecordAgentBodyHashMessage(logId, entryId, bodySha256))
	if errors.Is(err, ErrAgentSubkeyRevoked) || errors.Is(err, ErrRecordAgentUnsigned) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if signature == nil || signature.AgentId != agentId || len(signature.Signature) != ed25519.SignatureSize || len(signature.KeyId) != sha256.Size {
		// a reader would find it invalid, so it never goes out
		return nil, false, fmt.Errorf("%w: a provenance signature that is not this agent's", ErrRecordSealInvalid)
	}
	return newRecordAgentFraming(body.Size(), agentId.Bytes(), signature.KeyId, signature.Signature, signature.Cert), true, nil
}

// An agent-signed entry's sealed plaintext, opened: the kind's body as stored and what its agent signature came to.
type RecordAgentBody struct {
	// The kind's one message, as stored inside the AgentSignedBody.
	Body []byte
	// The agent the body names, which the header's agent_id must equal.
	AgentId    []byte
	Provenance RecordAgentProvenance
}

// Opens committed, the bytes an agent-signed entry's body_commitment covers, under header, its subkey's signature
// checked as version says: over log_id || entry_id || body under record-agent at 2, over log_id || entry_id ||
// SHA-256(body) under record-agent-hash at 3 (D-RECORD-17). The caller verified the header's signature under its
// writer's identity key and the commitment already, which is what vouches for the AgentCert inside (owner decision
// 821): this takes no key. For a reader of an Opening, a packet or an export line that knows its entry's version, once
// it has verified the header, as the record's own reader does for a stream entry. ErrRecordOpeningVersion for a version that seals no AgentSignedBody, and ErrRecordBodyInvalid for
// bytes that are no AgentSignedBody; a signature that does not verify, a version-3 one read as 2 or a version-2 one
// read as 3 among them, is no error but RecordAgentProvenanceInvalid, which the caller alarms on and never attributes.
// RecordAgentBodyOpenSource over the bytes whole, so the two read alike.
func RecordAgentBodyOpen(header *StoredRecordHeader, committed []byte, version uint32, settings *SidecarAgentSubkeySettings) (*RecordAgentBody, error) {
	opened, err := RecordAgentBodyOpenSource(header, BlobOf(committed), version, settings, nil)
	if err != nil {
		return nil, err
	}
	// a view of committed: the body as stored, copied
	return &RecordAgentBody{
		Body:       bytes.Clone(committed[opened.bodyOffset : opened.bodyOffset+opened.Body.Size()]),
		AgentId:    opened.AgentId,
		Provenance: opened.Provenance,
	}, nil
}

// RecordAgentBodyOpen of committed as a source (owner decision 815's follow-up 17; D-RECORD-17): the AgentSignedBody
// read from its framing alone (recordAgentBodyParse), its body a view hashed a chunk at a time at version 3, so a body
// of any size is held whole neither to parse nor to check. Version 2's subkey signed the body whole, so a version-2
// committed body past read's ReadAgentVersion2ByteCount does not read, ErrRecordBodyInvalid: a named exception, since
// no version-2 entry is deployed. A nil read is the defaults. Errors as RecordAgentBodyOpen's, and a read that fails,
// as itself.
func RecordAgentBodyOpenSource(header *StoredRecordHeader, committed BlobSource, version uint32, settings *SidecarAgentSubkeySettings, read *SidecarRecordSettings) (*RecordAgentBodySource, error) {
	if header == nil || header.Header == nil {
		return nil, fmt.Errorf("%w: no header", ErrRecordBodyInvalid)
	}
	if !recordEntryVersionAgentSigned(version) {
		return nil, fmt.Errorf("%w: version %d seals no AgentSignedBody", ErrRecordOpeningVersion, version)
	}
	if settings == nil {
		settings = DefaultSidecarAgentSubkeySettings()
	}
	if read == nil {
		read = defaultSidecarRecordSettings()
	}
	if version == recordEntryVersionAgent && int64(read.ReadAgentVersion2ByteCount) < committed.Size() {
		return nil, fmt.Errorf("%w: a version-2 body of %d bytes, past what a reader reads whole", ErrRecordBodyInvalid, committed.Size())
	}
	parsed, err := recordAgentBodyParse(committed, read.ReadAgentFieldByteCount)
	if errors.Is(err, ErrRecordBodyInvalid) {
		return nil, fmt.Errorf("%w: a version-%d body that is no AgentSignedBody: %v", ErrRecordBodyInvalid, version, err)
	}
	if err != nil {
		return nil, err
	}
	opened := &RecordAgentBodySource{
		Body:       parsed.body,
		AgentId:    parsed.agentId,
		Provenance: RecordAgentProvenanceInvalid,
		bodyOffset: parsed.bodyOffset,
	}
	headerAgentId := header.Header.GetAgentId()
	if len(headerAgentId) != len(Id{}) || !bytes.Equal(headerAgentId, parsed.agentId) {
		// the header, which the identity key signed, names another agent or none
		return opened, nil
	}
	logId := recordIdOf(header.Header.GetLogId())
	entryId := recordIdOf(header.Header.GetEntryId())
	// each version's message under its own tag, so neither signature verifies as the other's
	purpose := AgentProvenancePurposeRecordHash
	var message []byte
	if version == recordEntryVersionAgent {
		purpose = AgentProvenancePurposeRecord
		body, err := RecordStreamBytes(parsed.body)
		if err != nil {
			return nil, err
		}
		message = RecordAgentBodyMessage(logId, entryId, body)
		clear(body)
		defer clear(message)
	} else {
		// a chunk at a time: the body is never whole here
		bodySha256, err := recordSourceSha256(parsed.body)
		if err != nil {
			return nil, err
		}
		message = RecordAgentBodyHashMessage(logId, entryId, bodySha256)
	}
	// the header's writer signed it, as the caller verified, and its signature covers the certificate
	provenance, err := VerifyAgentProvenance(&AgentProvenanceCheck{
		SidecarId: recordIdOf(header.Header.GetWriterSidecarId()),
		EntryTime: time.UnixMilli(header.Header.GetTimeMillis()),
		AgentId:   recordIdOf(headerAgentId),
		Cert:      parsed.agentCert,
		KeyId:     parsed.keyId,
		Signature: parsed.signature,
		Purpose:   purpose,
		Message:   message,
		Settings:  settings,
	})
	switch {
	case err != nil:
	case provenance == AgentProvenanceVerified:
		opened.Provenance = RecordAgentProvenanceVerified
	case provenance == AgentProvenanceAsserted:
		opened.Provenance = RecordAgentProvenanceAsserted
	}
	return opened, nil
}

// An AgentSignedBody as its framing gives it: the body a view of the bytes it was read from, at bodyOffset for
// bodyByteCount, and the small fields copied.
type recordAgentParsed struct {
	body          BlobSource
	bodyOffset    int64
	bodyByteCount int64
	agentId       []byte
	keyId         []byte
	signature     []byte
	agentCert     []byte
}

// An AgentSignedBody read from source by its framing alone (the file header): its body a view, never read here, and
// each small field within fieldByteCount. ErrRecordBodyInvalid for bytes that are no AgentSignedBody.
func recordAgentBodyParse(source BlobSource, fieldByteCount int) (*recordAgentParsed, error) {
	parsed := &recordAgentParsed{}
	err := recordSourceFields(source, func(number protowire.Number, wireType protowire.Type, offset int64, length int64) error {
		if wireType != protowire.BytesType {
			// a known field in another wire type is an unknown one, as proto.Unmarshal keeps it
			return nil
		}
		var small *[]byte
		switch number {
		case recordAgentBodyBodyField:
			parsed.bodyOffset, parsed.bodyByteCount = offset, length
			return nil
		case recordAgentBodyAgentIdField:
			small = &parsed.agentId
		case recordAgentBodyKeyIdField:
			small = &parsed.keyId
		case recordAgentBodySignatureField:
			small = &parsed.signature
		case recordAgentBodyAgentCertField:
			small = &parsed.agentCert
		default:
			return nil
		}
		if int64(fieldByteCount) < length {
			return fmt.Errorf("%w: an AgentSignedBody field %d of %d bytes", ErrRecordBodyInvalid, number, length)
		}
		value := make([]byte, length)
		if err := recordReadFull(source, value, offset); err != nil {
			return err
		}
		*small = value
		return nil
	})
	if err != nil {
		return nil, err
	}
	parsed.body = BlobSection(source, parsed.bodyOffset, parsed.bodyByteCount)
	return parsed, nil
}

// The reader's streamed hook: RecordAgentBodyOpenSource over what it holds.
func recordAgentBodyOpenStream(args *recordAgentBodyOpenArgs) (*RecordAgentBodySource, error) {
	return RecordAgentBodyOpenSource(args.header, args.committed, args.version, args.settings, args.read)
}

// The reader's hook: RecordAgentBodyOpen over what it holds.
func recordAgentBodyOpen(args *recordAgentBodyOpenArgs) ([]byte, RecordAgentProvenance, error) {
	opened, err := RecordAgentBodyOpen(args.header, args.sealed, args.version, args.settings)
	if err != nil {
		return nil, "", err
	}
	return opened.Body, opened.Provenance, nil
}
