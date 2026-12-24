package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The decoded rows and acl alongside the digest and length of the original projection.
type configIndexedProjection struct {
	rows      *bridge.ProjectionRows
	acl       *protocol.AclRows
	digest    [sha256.Size]byte
	byteCount int64
	// rows' bytes, without the acl and what this reader doesn't interpret: what the next base's log part is compared
	// with once the state has taken rows over
	logRows []byte
}

// Opens a stored projection by the digest named in its base header.
type configIndexedProjectionSource interface {
	indexedProjection(digest [sha256.Size]byte) (BlobSource, error)
}

// Uses indexed rows for private replay and leaves retained or unindexed bytes to the ordinary reader.
func (self *ConfigLog) readIndexedProjection(source ConfigRowsSource, header *bridge.ProjectionHeader) (*configIndexedProjection, error) {
	if !self.rowsOnly || !self.indexedReplay {
		return nil, nil
	}
	if len(header.GetRowsSha256()) != sha256.Size {
		return nil, ErrConfigRowsUnavailable
	}
	digest := [sha256.Size]byte(header.GetRowsSha256())
	if retained, ok := source.(configRetainedRowsSource); ok {
		if _, found := retained.rows[digest]; found {
			return nil, nil
		}
		source = retained.next
	}
	indexed, ok := source.(configIndexedProjectionSource)
	if !ok {
		return nil, nil
	}
	blob, err := indexed.indexedProjection(digest)
	if err != nil {
		return nil, err
	}
	return decodeIndexedProjection(blob, digest, int64(header.GetRowsByteCount()))
}

// Decodes an immutable base through its field spans. The digest covers the
// exact stored protobuf, including fields this verifier does not interpret.
// The nested ACL is fed to its own message one field at a time.
func decodeIndexedProjection(source BlobSource, digest [sha256.Size]byte, byteCount int64) (*configIndexedProjection, error) {
	if err := checkIndexedProjectionBytes(source, digest, byteCount); err != nil {
		return nil, err
	}
	rows := &bridge.ProjectionRows{}
	acl := &protocol.AclRows{}
	wire := &recordWireReader{source: source, window: make([]byte, blobChunkByteCount)}
	merge := proto.UnmarshalOptions{Merge: true}
	fields := rows.ProtoReflect().Descriptor().Fields()
	aclNumber := fields.ByName("acl").Number()
	var aclField *recordWireField
	if err := wire.walk(0, byteCount, true, func(field *recordWireField) error {
		if field.wireType != protowire.BytesType || fields.ByNumber(field.number) == nil {
			return nil
		}
		if field.number == aclNumber {
			// A protobuf bytes field uses its last occurrence.
			aclField = field
			return nil
		}
		body, err := configIndexedFieldBytes(wire, field)
		if err != nil {
			return err
		}
		return merge.Unmarshal(body, rows)
	}); err != nil {
		return nil, err
	}
	if aclField != nil {
		if err := wire.walk(aclField.value, aclField.end, true, func(field *recordWireField) error {
			body, err := configIndexedFieldBytes(wire, field)
			if err != nil {
				return err
			}
			return merge.Unmarshal(body, acl)
		}); err != nil {
			return nil, err
		}
	}
	logRows, err := proto.Marshal(rows)
	if err != nil {
		return nil, err
	}
	return &configIndexedProjection{rows: rows, acl: acl, digest: digest, byteCount: byteCount, logRows: logRows}, nil
}

// Checks the stored length and digest against the base header before decoding any rows.
func checkIndexedProjectionBytes(source BlobSource, digest [sha256.Size]byte, byteCount int64) error {
	if source == nil || byteCount < 0 || configRowsMaxByteCount < byteCount || source.Size() != byteCount {
		return fmt.Errorf("%w: rows size differs from rows_byte_count", bridge.ErrBaseRefused)
	}
	actual, err := recordSourceSha256(source)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, digest[:]) {
		return fmt.Errorf("%w: rows do not hash to rows_sha256", bridge.ErrBaseRefused)
	}
	return nil
}

// Borrows a field from the read window or copies it when it crosses the window boundary.
func configIndexedFieldBytes(wire *recordWireReader, field *recordWireField) ([]byte, error) {
	if wire.windowStart <= field.start && field.end <= wire.windowEnd {
		return wire.window[field.start-wire.windowStart : field.end-wire.windowStart], nil
	}
	body := make([]byte, field.end-field.start)
	if err := recordReadFull(wire.source, body, field.start); err != nil {
		return nil, err
	}
	return body, nil
}
