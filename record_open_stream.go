// RECORD.md section 5.2's one-shot XChaCha20-Poly1305 open, streamed into a Blob, and the reads after it that a body
// past the working set takes as it streams (owner decision 815's follow-up 17; D-RECORD-17; D-MCP-40; §11.15's
// 4 MiB working set; §22.9's memory row):
//
//	open      RecordOpenStream: x/crypto's open taken apart as recordOpenCheck takes it (record_seal.go), the sealed
//	          body read a chunk at a time, Poly1305 over the ciphertext, ChaCha20 XORed into it, body_commitment's
//	          SHA-256 over the plaintext, and the plaintext written into a Blob on the caller's budget, spilling to the
//	          sealed store's scratch past it. The seal is one-shot: one tag over the whole ciphertext, as RECORD.md
//	          section 5.2 has it, never a tag a frame; D-MCP-40's "each frame's tag" is the chunks that one tag's MAC
//	          reads (storage-plan-record-stream-check, QD-1566, option 1, decided 2026-12-01; the owner holds RECORD.md's
//	          single tag correct). The Blob is released only after the tag and the commitment both hold: before then
//	          it is the open's scratch, aborted on a failure, never returned. A version-2 body is read whole within the
//	          blob cap, ReadAgentVersion2ByteCount, the same answer's named exception
//	framing   recordAgentBodyParse: an AgentSignedBody read from its framing alone, field by field as proto.Unmarshal
//	          reads it (a field repeated, the last one standing; a known field in another wire type, an unknown
//	          one), its body a BlobSource view of the opened bytes and its four small fields copied, each within
//	          SidecarRecordSettings.ReadAgentFieldByteCount
//	caps      recordBodyValidateSource: a kind's caps held to a body past ReadBodyByteCount. A blob's and a session
//	          blob's content is the one field that may be large: its length is held to BlobByteCount and the rest of
//	          the message, read apart from it, is held to its kind's rules. Any other kind is read whole up to
//	          ReadBodyWholeByteCount and is over its caps past it, so no check goes unbuilt
//
// The version-3 signature's hash is record_agent_body.go's, on the legs that link agent subkeys.
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"
	"google.golang.org/protobuf/encoding/protowire"
)

// RecordOpen of a sealed body read from a source a chunk at a time, into a Blob on budget in store's scratch past it,
// so neither the sealed body nor its plaintext is ever whole here. The Blob holds the same bytes RecordOpen returns,
// and the errors are RecordOpen's: ErrRecordBodyInvalid for a body that does not open or commit, and a read or a
// write that fails, as itself. Nothing of the plaintext is returned unless the tag and the commitment hold. The
// caller closes the Blob.
func RecordOpenStream(header *StoredRecordHeader, sealedBody BlobSource, key []byte, salt []byte, store SidecarStore, budget *BlobBudget) (*Blob, error) {
	if header == nil || header.Header == nil {
		return nil, fmt.Errorf("%w: no header", ErrRecordBodyInvalid)
	}
	if len(key) != RecordKeyByteCount || len(salt) != RecordSaltByteCount {
		return nil, fmt.Errorf("%w: a key of %d bytes and a salt of %d", ErrRecordBodyInvalid, len(key), len(salt))
	}
	testHookSecret("record_entry_key", key)
	testHookSecret("record_entry_salt", salt)
	size := sealedBody.Size()
	if size < RecordSealNonceByteCount+chacha20poly1305.Overhead || recordSealMessageMaxByteCount < size-RecordSealNonceByteCount {
		return nil, fmt.Errorf("%w: a sealed body of %d bytes", ErrRecordBodyInvalid, size)
	}
	reader := NewBlobReader(sealedBody)
	defer reader.Close()
	nonce := make([]byte, RecordSealNonceByteCount)
	if err := recordReadFull(reader, nonce, 0); err != nil {
		return nil, err
	}
	tag := make([]byte, poly1305.TagSize)
	if err := recordReadFull(reader, tag, size-poly1305.TagSize); err != nil {
		return nil, err
	}
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordBodyInvalid, err)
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
	writer := NewBlobWriter(store, budget)
	released := false
	defer func() {
		if !released {
			// the open's scratch: never returned before the tag
			writer.Abort()
		}
	}()
	chunk := make([]byte, blobChunkByteCount)
	defer clear(chunk)
	for at := int64(0); at < ciphertextByteCount; {
		part := chunk[:min(int64(len(chunk)), ciphertextByteCount-at)]
		if err := recordReadFull(reader, part, RecordSealNonceByteCount+at); err != nil {
			return nil, err
		}
		mac.Write(part)
		stream.XORKeyStream(part, part)
		commitment.Write(part)
		if _, err := writer.Write(part); err != nil {
			return nil, err
		}
		at += int64(len(part))
	}
	mac.Write(padding[:(16-ciphertextByteCount%16)%16])
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lengths[8:], uint64(ciphertextByteCount))
	mac.Write(lengths[:])
	if !mac.Verify(tag) {
		return nil, fmt.Errorf("%w: it does not open", ErrRecordBodyInvalid)
	}
	if !bytes.Equal(commitment.Sum(nil), header.Header.GetBodyCommitment()) {
		return nil, fmt.Errorf("%w: its commitment is not the header's", ErrRecordBodyInvalid)
	}
	released = true
	return writer.Blob()
}

// A varint of source at offset: its value and its length. ErrRecordBodyInvalid for one that does not parse.
func recordSourceVarint(source BlobSource, offset int64) (uint64, int, error) {
	var buffer [binary.MaxVarintLen64]byte
	n := min(int64(len(buffer)), source.Size()-offset)
	if n <= 0 {
		return 0, 0, fmt.Errorf("%w: framing cut short", ErrRecordBodyInvalid)
	}
	if err := recordReadFull(source, buffer[:n], offset); err != nil {
		return 0, 0, err
	}
	value, length := protowire.ConsumeVarint(buffer[:n])
	if length < 0 {
		return 0, 0, fmt.Errorf("%w: a varint that does not parse", ErrRecordBodyInvalid)
	}
	return value, length, nil
}

// Walks source's top-level protobuf fields as proto.Unmarshal reads them, calling field with each one's number, wire
// type, and its value's offset and length as stored: a length-delimited one's past its length, a varint's its own
// bytes, a fixed one's 4 or 8. A group, a field numbered 0 and framing cut short do not parse: ErrRecordBodyInvalid.
func recordSourceFields(source BlobSource, field func(number protowire.Number, wireType protowire.Type, offset int64, length int64) error) error {
	size := source.Size()
	for at := int64(0); at < size; {
		tag, n, err := recordSourceVarint(source, at)
		if err != nil {
			return err
		}
		at += int64(n)
		number, wireType := protowire.DecodeTag(tag)
		if number < protowire.MinValidNumber || protowire.MaxValidNumber < number {
			return fmt.Errorf("%w: field number %d", ErrRecordBodyInvalid, number)
		}
		var length int64
		switch wireType {
		case protowire.VarintType:
			_, n, err := recordSourceVarint(source, at)
			if err != nil {
				return err
			}
			length = int64(n)
		case protowire.Fixed32Type:
			length = 4
		case protowire.Fixed64Type:
			length = 8
		case protowire.BytesType:
			value, n, err := recordSourceVarint(source, at)
			if err != nil {
				return err
			}
			at += int64(n)
			if uint64(size-at) < value {
				return fmt.Errorf("%w: a field of %d bytes past its message's end", ErrRecordBodyInvalid, value)
			}
			length = int64(value)
		default:
			return fmt.Errorf("%w: wire type %d", ErrRecordBodyInvalid, wireType)
		}
		if size-at < length {
			return fmt.Errorf("%w: framing cut short", ErrRecordBodyInvalid)
		}
		if err := field(number, wireType, at, length); err != nil {
			return err
		}
		at += length
	}
	return nil
}

// An agent-signed entry's sealed plaintext, opened from a source (RecordAgentBodyOpenSource): the kind's body a view
// of it, never read whole.
type RecordAgentBodySource struct {
	// The kind's one message, a view of the source the AgentSignedBody was read from, at bodyOffset.
	Body       BlobSource
	AgentId    []byte
	Provenance RecordAgentProvenance
	bodyOffset int64
}

// The one large field of a kind whose body may pass ReadBodyByteCount: its field number, and the message read
// without it.
func recordBodyLargeField(kind RecordKind) (protowire.Number, bool) {
	switch kind {
	case RecordKindBlob:
		// BlobBody.content
		return 2, true
	case RecordKindSessionBlob:
		return recordSessionBlobContentField, true
	}
	return 0, false
}

// RecordBodyValidateStored of a body as a source, for a body past settings.ReadBodyByteCount (the file header): the
// large field's length held to BlobByteCount and the rest of the message to its kind's rules, or for a kind with no
// large field the body read whole within ReadBodyWholeByteCount. ErrRecordBodyOverCap as RecordBodyValidateStored's;
// a read that fails, as itself.
func recordBodyValidateSource(kind RecordKind, body BlobSource, settings *SidecarRecordSettings) error {
	largeNumber, ok := recordBodyLargeField(kind)
	if !ok {
		if int64(settings.ReadBodyWholeByteCount) < body.Size() {
			return fmt.Errorf("%w: a %s body of %d bytes, past what a reader reads whole", ErrRecordBodyOverCap, kind, body.Size())
		}
		whole, err := RecordStreamBytes(body)
		if err != nil {
			return err
		}
		defer clear(whole)
		return RecordBodyValidateStored(kind, whole)
	}
	// the rest of the message as stored, every field but the large one, within the whole bound
	rest := []byte{}
	largeByteCount := int64(0)
	err := recordSourceFields(body, func(number protowire.Number, wireType protowire.Type, offset int64, length int64) error {
		if number == largeNumber && wireType == protowire.BytesType {
			// the last one stands, as proto.Unmarshal reads it
			largeByteCount = length
			return nil
		}
		if int64(settings.ReadBodyWholeByteCount) < int64(len(rest))+length {
			return fmt.Errorf("%w: a %s body's other fields past %d bytes", ErrRecordBodyOverCap, kind, settings.ReadBodyWholeByteCount)
		}
		rest = protowire.AppendTag(rest, number, wireType)
		if wireType == protowire.BytesType {
			rest = protowire.AppendVarint(rest, uint64(length))
		}
		value := make([]byte, length)
		if err := recordReadFull(body, value, offset); err != nil {
			return err
		}
		rest = append(rest, value...)
		return nil
	})
	if errors.Is(err, ErrRecordBodyInvalid) {
		return fmt.Errorf("%w: a %s body that does not parse: %v", ErrRecordBodyOverCap, kind, err)
	}
	if err != nil {
		return err
	}
	if err := RecordBodyValidateStored(kind, rest); err != nil {
		return err
	}
	if int64(DefaultRecordBodySettings().BlobByteCount) < largeByteCount {
		return fmt.Errorf("%w: %s content of %d bytes", ErrRecordBodyOverCap, kind, largeByteCount)
	}
	return nil
}
