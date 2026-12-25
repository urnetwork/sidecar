//go:build !sidecar_http && !ios_extension

// The records a send's proof travels in, on the stream to smtpedge itself (§14.5; owner decision 1214). A part is
// megabytes, so it goes in pieces, in order, on the one stream that reaches the edge holding the connection. After
// the preamble's frames that stream carries whole TLS records both ways, so a proof's pieces are framed as TLS
// frames its own (RFC 8446 §5.1): one octet of type, two of version, two of length, then at most
// SmtpProofRecordPayloadMaxByteCount octets. Their types are values TLS never assigns and their version is no TLS
// version, so neither end can take one for the other:
//
//	handshake         sidecar -> edge   SmtpHandshake, whole: TLS 1.3's disclosed SHTS (E2)
//	part              sidecar -> edge   the next octets of a part: u32be head length ‖ head ‖ proof, the head a
//	                                    SmtpProof whose proof field is empty and whose proof_byte_count says how
//	                                    many octets of proof follow, which the edge bounds and charges before it
//	                                    reads one; an octet past them is refused
//	handshake result  edge -> sidecar   SmtpHandshakeResult
//	part result       edge -> sidecar   SmtpProofResult
//
// An edge takes these out of the stream before its session sees a record and never writes one to an MX, and ends a
// connection whose MX sent one. A sidecar's stream (smtp_channel.go) takes them out before its TLS client reads.
// The two ends share this file, so the form has one writer and one reader.
//
// Nothing here logs, and no error quotes a payload (D-SMTP-10).

package sidecar

import (
	"encoding/binary"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The record types and form (the file header): identifiers of the wire.
const (
	SmtpProofRecordHandshake       uint8 = 0xf0
	SmtpProofRecordPart            uint8 = 0xf1
	SmtpProofRecordHandshakeResult uint8 = 0xf2
	SmtpProofRecordPartResult      uint8 = 0xf3

	smtpProofRecordVersion = 0x5552
	// A record's header, TLS's own.
	SmtpProofRecordHeaderByteCount = 5
	// A record's payload at most: 2^14, a TLS record's plaintext.
	SmtpProofRecordPayloadMaxByteCount = 16 * 1024
	// The length ahead of a part's head.
	SmtpProofPartPrefixByteCount = 4
)

var (
	// A proof record or a part's head outside its form.
	ErrSmtpProofRecord = errors.New("smtp proof record: outside its form")
)

// Whether a record's first octet is a proof record's.
func IsSmtpProofRecord(record []byte) bool {
	return 0 < len(record) && SmtpProofRecordHandshake <= record[0]
}

// One proof record of recordType around payload, at most SmtpProofRecordPayloadMaxByteCount octets.
func EncodeSmtpProofRecord(recordType uint8, payload []byte) ([]byte, error) {
	if SmtpProofRecordPayloadMaxByteCount < len(payload) {
		return nil, fmt.Errorf("%w: a %d-octet payload", ErrSmtpProofRecord, len(payload))
	}
	record := make([]byte, SmtpProofRecordHeaderByteCount, SmtpProofRecordHeaderByteCount+len(payload))
	record[0] = recordType
	binary.BigEndian.PutUint16(record[1:3], smtpProofRecordVersion)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	return append(record, payload...), nil
}

// The type and payload of one whole record IsSmtpProofRecord names. The payload is record's own octets.
func DecodeSmtpProofRecord(record []byte) (recordType uint8, payload []byte, err error) {
	if len(record) < SmtpProofRecordHeaderByteCount || binary.BigEndian.Uint16(record[1:3]) != smtpProofRecordVersion ||
		len(record) != SmtpProofRecordHeaderByteCount+int(binary.BigEndian.Uint16(record[3:5])) ||
		SmtpProofRecordHeaderByteCount+SmtpProofRecordPayloadMaxByteCount < len(record) {
		return 0, nil, fmt.Errorf("%w: a record's header", ErrSmtpProofRecord)
	}
	switch record[0] {
	case SmtpProofRecordHandshake, SmtpProofRecordPart, SmtpProofRecordHandshakeResult, SmtpProofRecordPartResult:
		return record[0], record[SmtpProofRecordHeaderByteCount:], nil
	}
	return 0, nil, fmt.Errorf("%w: type %#x", ErrSmtpProofRecord, record[0])
}

// One message as a proof record of recordType.
func encodeSmtpProofMessage(recordType uint8, message proto.Message) ([]byte, error) {
	payload, err := proto.Marshal(message)
	if err != nil {
		return nil, err
	}
	return EncodeSmtpProofRecord(recordType, payload)
}

// SmtpHandshakeResult's record, as an edge answers it.
func EncodeSmtpHandshakeResultRecord(result *protocol.SmtpHandshakeResult) ([]byte, error) {
	return encodeSmtpProofMessage(SmtpProofRecordHandshakeResult, result)
}

// SmtpProofResult's record, as an edge answers it.
func EncodeSmtpProofResultRecord(result *protocol.SmtpProofResult) ([]byte, error) {
	return encodeSmtpProofMessage(SmtpProofRecordPartResult, result)
}

// What goes ahead of a part's proof: the head's length, then every field of part but its proof, whose length stands for
// it, under sendId, which stands for the part's own, so a part names no other send.
func EncodeSmtpProofPartHead(sendId []byte, part *SmtpProofPart) ([]byte, error) {
	if part == nil {
		return nil, fmt.Errorf("%w: no part", ErrSmtpProofRecord)
	}
	head, err := proto.Marshal(&protocol.SmtpProof{
		SendId:            sendId,
		Index:             part.Index,
		Mode:              part.Mode,
		FirstRecord:       part.FirstRecord,
		LastRecord:        part.LastRecord,
		Last:              part.Last,
		ServerRecordCount: part.ServerRecordCount,
		Records:           part.Records,
		KeyCommitment:     part.KeyCommitment,
		ReplyCount:        part.ReplyCount,
		HeaderRecordCount: part.HeaderRecordCount,
		Carry:             part.Carry,
		ProofByteCount:    uint64(len(part.Proof)),
	})
	if err != nil {
		return nil, err
	}
	encoded := make([]byte, SmtpProofPartPrefixByteCount, SmtpProofPartPrefixByteCount+len(head))
	binary.BigEndian.PutUint32(encoded, uint32(len(head)))
	return append(encoded, head...), nil
}

// The part a head's octets name, its length prefix gone and its Proof nil. A head that carries a proof of its own is
// refused: a proof's octets come after it, as many as ProofByteCount says.
func DecodeSmtpProofPartHead(head []byte) (*SmtpProofPart, error) {
	proof := &protocol.SmtpProof{}
	if err := proto.Unmarshal(head, proof); err != nil {
		return nil, fmt.Errorf("%w: a part's head does not decode", ErrSmtpProofRecord)
	}
	if len(proof.GetProof()) != 0 {
		return nil, fmt.Errorf("%w: a proof inside a part's head", ErrSmtpProofRecord)
	}
	return &SmtpProofPart{
		SendId:            proof.GetSendId(),
		Index:             proof.GetIndex(),
		Mode:              proof.GetMode(),
		FirstRecord:       proof.GetFirstRecord(),
		LastRecord:        proof.GetLastRecord(),
		Last:              proof.GetLast(),
		ServerRecordCount: proof.GetServerRecordCount(),
		Records:           proof.GetRecords(),
		KeyCommitment:     proof.GetKeyCommitment(),
		ReplyCount:        proof.GetReplyCount(),
		HeaderRecordCount: proof.GetHeaderRecordCount(),
		Carry:             proof.GetCarry(),
		ProofByteCount:    proof.GetProofByteCount(),
	}, nil
}

// The part whose head is the octets gathered so far, and how many of them it took: nil while more are needed. A head
// longer than headMaxByteCount is refused from its length alone, before an octet of it is kept.
func TakeSmtpProofPartHead(gathered []byte, headMaxByteCount int) (part *SmtpProofPart, byteCount int, err error) {
	if len(gathered) < SmtpProofPartPrefixByteCount {
		return nil, 0, nil
	}
	length := binary.BigEndian.Uint32(gathered)
	if length == 0 || uint64(max(headMaxByteCount, 0)) < uint64(length) {
		return nil, 0, fmt.Errorf("%w: a %d-octet head", ErrSmtpProofRecord, length)
	}
	byteCount = SmtpProofPartPrefixByteCount + int(length)
	if len(gathered) < byteCount {
		return nil, 0, nil
	}
	if part, err = DecodeSmtpProofPartHead(gathered[SmtpProofPartPrefixByteCount:byteCount]); err != nil {
		return nil, 0, err
	}
	return part, byteCount, nil
}
