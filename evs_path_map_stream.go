package sidecar

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A reader of the original Signed EvsPathMap bytes. It locates the last body occurrence, as protobuf
// decoding does, without allocating the part. The map copy already knows the exact signed-part hash.
// For a replay, the returned envelope also describes the identity signature; the caller checks it
// with the appropriate key and the original signed body.
type EvsScannedPathMap struct {
	source BlobSource
	body   evsPathMapField
	signer evsPathMapField
	keyId  evsPathMapField
	sig    evsPathMapField
	public evsPathMapField
	web    bool
}

// Locates the body and the identity envelope in an exact signed part. It validates framing without
// decoding the whole part, including unknown fields and a nested presence envelope.
func ScanEvsPathMapEnvelope(source BlobSource) (*EvsScannedPathMap, error) {
	if source.Size() <= 0 || int64(DefaultEvsFormatSettings().PathMapMaxByteCount) < source.Size() {
		return nil, fmt.Errorf("%w: a path map part of %d bytes", ErrEvsPushInvalid, source.Size())
	}
	result := &EvsScannedPathMap{source: source}
	var signedType uint32
	err := scanEvsPathMapFields(source, 0, source.Size(), func(field evsPathMapField) error {
		if field.kind == protowire.VarintType && field.number == 6 {
			signedType = uint32(field.value)
		}
		if field.kind != protowire.BytesType {
			return nil
		}
		switch field.number {
		case 1:
			result.body = field
		case 2:
			result.signer = field
		case 3:
			result.keyId = field
		case 4:
			result.sig = field
		case 5:
			result.web = true
			return scanEvsPathMapFields(source, field.offset, field.size, nil)
		case 7:
			result.public = field
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if result.body.size == 0 || signedType != uint32(bridge.SignedType_SIGNED_EVS_PATH_MAP) {
		return nil, fmt.Errorf("%w: not a signed path map", ErrEvsPushInvalid)
	}
	return result, nil
}

// IdentitySigner checks the envelope shape required by migration before selecting a mapper's key.
func (self *EvsScannedPathMap) IdentitySigner() (Id, error) {
	if self.signer.size != 16 || self.keyId.size != 0 || self.sig.size == 0 || self.web {
		return Id{}, fmt.Errorf("%w: invalid path map identity envelope", ErrEvsPushInvalid)
	}
	var signer Id
	_, err := self.source.ReadAt(signer[:], self.signer.offset)
	return signer, err
}

// Signed returns the original signed body and envelope fields used by the bridge identity verifier.
// The verifier's API takes the body whole. A caller that authenticates using a previously checked
// commitment can walk the map without allocating it.
func (self *EvsScannedPathMap) Signed() (*bridge.Signed, error) {
	signer, err := self.IdentitySigner()
	if err != nil {
		return nil, err
	}
	signed := &bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_EVS_PATH_MAP), SignerId: signer.Bytes()}
	for _, part := range []struct {
		dest  *[]byte
		field evsPathMapField
	}{{&signed.Body, self.body}, {&signed.Signature, self.sig}, {&signed.PublicKey, self.public}} {
		if part.field.size == 0 {
			continue
		}
		raw, err := part.field.read(self.source)
		if err != nil {
			return nil, err
		}
		*part.dest = raw
	}
	return signed, nil
}

// Walk checks a part's source header and its moves, one move at a time. It calls visit only for
// decoded, shape-checked moves. A caller must finish the whole part and verify its commitment before
// publishing any move. The returned header doesn't hold the moves.
func (self *EvsScannedPathMap) Walk(visit func(*protocol.EvsPathMove) error) (*protocol.EvsPathMap, error) {
	pathMap := &protocol.EvsPathMap{}
	err := scanEvsPathMapFields(self.source, self.body.offset, self.body.size, func(field evsPathMapField) error {
		switch field.kind {
		case protowire.VarintType:
			switch field.number {
			case 3:
				pathMap.PathEpoch = field.value
			case 4:
				pathMap.Part = uint32(field.value)
			case 5:
				pathMap.Parts = uint32(field.value)
			case 7:
				pathMap.SourceVersion = field.value
			}
		case protowire.BytesType:
			var err error
			switch field.number {
			case 1:
				pathMap.RepoId, err = field.readSize(self.source, 16)
			case 2:
				pathMap.RefId, err = field.readSize(self.source, 16)
			case 8:
				pathMap.SourceChain, err = field.readSize(self.source, 32)
			}
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(pathMap.GetRepoId()) != 16 || len(pathMap.GetRefId()) != 16 || pathMap.GetPathEpoch() < 2 ||
		pathMap.GetPart() == 0 || pathMap.GetParts() < pathMap.GetPart() ||
		uint32(DefaultEvsFormatSettings().PathMapMaxPartCount) < pathMap.GetParts() || len(pathMap.GetSourceChain()) != 32 {
		return nil, fmt.Errorf("%w: a path map out of shape", ErrEvsPushInvalid)
	}
	err = scanEvsPathMapFields(self.source, self.body.offset, self.body.size, func(field evsPathMapField) error {
		if field.number != 6 || field.kind != protowire.BytesType {
			return nil
		}
		raw, err := field.read(self.source)
		if err != nil {
			return err
		}
		move := &protocol.EvsPathMove{}
		if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, move); err != nil {
			return fmt.Errorf("%w: a path map move that does not parse", ErrEvsPushInvalid)
		}
		if err := checkEvsPathMove(move, pathMap.GetPathEpoch()); err != nil {
			return err
		}
		if visit != nil {
			return visit(move)
		}
		return nil
	})
	return pathMap, err
}

type evsPathMapField struct {
	number protowire.Number
	kind   protowire.Type
	value  uint64
	offset int64
	size   int64
}

func (self evsPathMapField) read(source io.ReaderAt) ([]byte, error) {
	if self.size == 0 {
		return nil, nil
	}
	raw := make([]byte, self.size)
	_, err := source.ReadAt(raw, self.offset)
	return raw, err
}

func (self evsPathMapField) readSize(source io.ReaderAt, size int64) ([]byte, error) {
	if self.size != size {
		return nil, nil
	}
	return self.read(source)
}

type evsPathMapWireReader struct {
	*bufio.Reader
	offset int64
}

func (self *evsPathMapWireReader) ReadByte() (byte, error) {
	b, err := self.Reader.ReadByte()
	if err == nil {
		self.offset++
	}
	return b, err
}

// Visits top-level fields, with absolute byte spans for length-delimited fields. Unknown groups are
// consumed without retaining their bodies. All field sizes are bounded by their containing message.
func scanEvsPathMapFields(source io.ReaderAt, offset int64, size int64, visit func(evsPathMapField) error) error {
	reader := &evsPathMapWireReader{Reader: bufio.NewReader(io.NewSectionReader(source, offset, size)), offset: offset}
	end := offset + size
	var groups []protowire.Number
	invalid := func() error {
		return fmt.Errorf("%w: malformed path map framing", ErrEvsPushInvalid)
	}
	for reader.offset < end {
		tag, err := binary.ReadUvarint(reader)
		number, kind := protowire.DecodeTag(tag)
		if err != nil || tag>>3 > uint64(protowire.MaxValidNumber) || !number.IsValid() {
			return invalid()
		}
		field := evsPathMapField{number: number, kind: kind}
		switch kind {
		case protowire.VarintType:
			field.value, err = binary.ReadUvarint(reader)
		case protowire.BytesType:
			length, lengthErr := binary.ReadUvarint(reader)
			if lengthErr != nil || uint64(end-reader.offset) < length {
				return invalid()
			}
			field.offset, field.size = reader.offset, int64(length)
		case protowire.Fixed32Type:
			field.size = 4
		case protowire.Fixed64Type:
			field.size = 8
		case protowire.StartGroupType:
			if len(groups) == protowire.DefaultRecursionLimit {
				return invalid()
			}
			groups = append(groups, number)
			continue
		case protowire.EndGroupType:
			if len(groups) == 0 || groups[len(groups)-1] != number {
				return invalid()
			}
			groups = groups[:len(groups)-1]
			continue
		default:
			return invalid()
		}
		if err != nil || end-reader.offset < field.size {
			return invalid()
		}
		if field.size != 0 {
			if _, err := reader.Discard(int(field.size)); err != nil {
				return err
			}
			reader.offset += field.size
		}
		if visit != nil && len(groups) == 0 {
			if err := visit(field); err != nil {
				return err
			}
		}
	}
	if len(groups) != 0 {
		return invalid()
	}
	return nil
}
