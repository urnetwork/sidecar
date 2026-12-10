//go:build !ios_extension

package sidecar

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/encoding/protowire"
)

// Reads only Signed.body's part-count field. The statement's path_map_sha256 authenticates the bytes when the
// caller streams this part and the rest through the map hasher before keeping them.
func evsMigrationMapPartCount(part BlobSource) (uint32, error) {
	format := DefaultEvsFormatSettings()
	if int64(format.PathMapMaxByteCount) < part.Size() {
		return 0, fmt.Errorf("%w: a map part of %d bytes", ErrEvsReplyInvalid, part.Size())
	}
	reader := NewBlobReader(part)
	defer reader.Close()
	var count uint64
	if err := evsMigrationMapFields(reader, func(number protowire.Number, value uint64, body io.Reader) error {
		if number != evsSignedBodyNumber || body == nil {
			return nil
		}
		count = 0
		return evsMigrationMapFields(body, func(number protowire.Number, value uint64, body io.Reader) error {
			if number == 5 && body == nil { // EvsPathMap.parts.
				count = value
			}
			return nil
		})
	}); err != nil {
		return 0, fmt.Errorf("%w: a path map part that does not parse: %w", ErrEvsReplyInvalid, err)
	}
	if count == 0 || uint64(format.PathMapMaxPartCount) < count {
		return 0, fmt.Errorf("%w: a path map of %d parts", ErrEvsReplyInvalid, count)
	}
	return uint32(count), nil
}

// Visits scalar and length-delimited fields without allocating their contents. The visitor sees numeric values for
// varints and a bounded reader for bytes fields; all remaining bytes in a field are consumed before the next field.
func evsMigrationMapFields(in io.Reader, visit func(protowire.Number, uint64, io.Reader) error) error {
	reader := bufio.NewReader(in)
	for {
		tag, err := binary.ReadUvarint(reader)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		number, kind := protowire.DecodeTag(tag)
		if !number.IsValid() {
			return ErrEvsReplyInvalid
		}
		switch kind {
		case protowire.VarintType:
			value, err := binary.ReadUvarint(reader)
			if err != nil {
				return err
			}
			if err := visit(number, value, nil); err != nil {
				return err
			}
		case protowire.BytesType:
			length, err := binary.ReadUvarint(reader)
			if err != nil || uint64(DefaultEvsFormatSettings().PathMapMaxByteCount) < length {
				return ErrEvsReplyInvalid
			}
			body := &io.LimitedReader{R: reader, N: int64(length)}
			if err := visit(number, 0, body); err != nil {
				return err
			}
			if _, err := io.CopyN(io.Discard, body, body.N); err != nil {
				return err
			}
		case protowire.Fixed32Type, protowire.Fixed64Type:
			length := int64(4)
			if kind == protowire.Fixed64Type {
				length = 8
			}
			if _, err := io.CopyN(io.Discard, reader, length); err != nil {
				return err
			}
		default:
			return ErrEvsReplyInvalid
		}
	}
}
