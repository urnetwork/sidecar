//go:build !ios_extension

package sidecar

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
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
	return evsReadMigrationMapPartCount(reader)
}

// Reads the map part count from a stream whose signed envelope is bounded.
func evsReadMigrationMapPartCount(reader io.Reader) (uint32, error) {
	format := DefaultEvsFormatSettings()
	var count uint32
	var bodyErr error
	part := &io.LimitedReader{R: reader, N: int64(format.PathMapMaxByteCount) + 1}
	if err := evsMigrationMapFields(part, func(number protowire.Number, value uint64, body io.Reader) error {
		if number != evsSignedBodyNumber || body == nil {
			return nil
		}
		// Signed.body is opaque bytes. A later occurrence replaces even a body that cannot
		// be parsed as a map, so judge only the final one's count and framing.
		count = 0
		bodyErr = evsMigrationMapFields(body, func(number protowire.Number, value uint64, body io.Reader) error {
			if number == 5 && body == nil { // EvsPathMap.parts.
				count = uint32(value)
			}
			return nil
		})
		return nil
	}); err != nil {
		return 0, fmt.Errorf("%w: a path map part that does not parse: %w", ErrEvsReplyInvalid, err)
	}
	if bodyErr != nil {
		return 0, fmt.Errorf("%w: a path map body that does not parse: %w", ErrEvsReplyInvalid, bodyErr)
	}
	if part.N == 0 || count == 0 || uint32(format.PathMapMaxPartCount) < count {
		return 0, fmt.Errorf("%w: a path map of %d parts", ErrEvsReplyInvalid, count)
	}
	return count, nil
}

// Visits scalar and length-delimited fields without allocating their contents. The visitor sees numeric values for
// varints and a bounded reader for bytes fields; all remaining bytes in a field are consumed before the next field.
func evsMigrationMapFields(in io.Reader, visit func(protowire.Number, uint64, io.Reader) error) error {
	reader := bufio.NewReader(in)
	var groups []protowire.Number
	for {
		tag, err := binary.ReadUvarint(reader)
		if errors.Is(err, io.EOF) {
			if len(groups) != 0 {
				return ErrEvsReplyInvalid
			}
			return nil
		}
		if err != nil {
			return err
		}
		number, kind := protowire.DecodeTag(tag)
		if !evsPathMapFieldNumberValid(number, len(groups)) {
			return ErrEvsReplyInvalid
		}
		switch kind {
		case protowire.VarintType:
			value, err := binary.ReadUvarint(reader)
			if err != nil {
				return err
			}
			if len(groups) == 0 {
				if err := visit(number, value, nil); err != nil {
					return err
				}
			}
		case protowire.BytesType:
			length, err := binary.ReadUvarint(reader)
			if err != nil || uint64(DefaultEvsFormatSettings().PathMapMaxByteCount) < length {
				return ErrEvsReplyInvalid
			}
			body := &io.LimitedReader{R: reader, N: int64(length)}
			if len(groups) == 0 {
				if err := visit(number, 0, body); err != nil {
					return err
				}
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
		case protowire.StartGroupType:
			if len(groups) >= evsPathMapMaxGroupDepth {
				return ErrEvsReplyInvalid
			}
			groups = append(groups, number)
		case protowire.EndGroupType:
			if len(groups) == 0 || groups[len(groups)-1] != number {
				return ErrEvsReplyInvalid
			}
			groups = groups[:len(groups)-1]
		default:
			return ErrEvsReplyInvalid
		}
	}
}

// Stages the exact signed parts already held to the source push's map hash. The upload hashes a part at a time and
// lends its body directly from the sealed mirror on every attempt, including after a process restart.
func (self *evsReseedRun) uploadMigrationPathMap(ctx context.Context, statement *EvsStatement) (Id, error) {
	push := statement.Push
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0 {
		return Id{}, nil
	}
	refId := Id(push.GetRefId())
	partKey := func(part uint32) EvsMirrorKey {
		return EvsMirrorMapPartKey(refId, push.GetPathEpoch(), push.GetPathMapSha256(), part)
	}
	reader, err := self.open(partKey(1))
	if err != nil {
		return Id{}, err
	}
	count, err := evsReadMigrationMapPartCount(reader)
	reader.Close()
	if err != nil {
		return Id{}, err
	}
	stage := Id(statement.Sha256[:16])
	for part := uint32(1); part <= count; part++ {
		if err := self.uploadMigrationPathMapPart(ctx, statement, stage, partKey(part), part); err != nil {
			return Id{}, err
		}
	}
	return stage, nil
}

// Hashes one part and streams it from the sealed mirror to a private staging key.
func (self *evsReseedRun) uploadMigrationPathMapPart(ctx context.Context, statement *EvsStatement, stage Id, key EvsMirrorKey, part uint32) error {
	reader, err := self.open(key)
	if err != nil {
		return err
	}
	hash := sha256.New()
	byteCount, err := io.Copy(hash, reader)
	reader.Close()
	if err != nil {
		return err
	}
	if byteCount <= 0 || int64(DefaultEvsFormatSettings().PathMapMaxByteCount) < byteCount {
		return fmt.Errorf("%w: a map part of %d bytes", ErrEvsMirrorObjectInvalid, byteCount)
	}
	query := url.Values{
		"migration":   {evsUrlId(self.migrationId)},
		"map_stage":   {evsUrlId(stage)},
		"map_part":    {strconv.FormatUint(uint64(part), 10)},
		"statement":   {base64.RawURLEncoding.EncodeToString(statement.Bytes)},
		"part_sha256": {hex.EncodeToString(hash.Sum(nil))},
	}
	if self.priorVersion != 0 {
		query.Set("prior_version", strconv.FormatUint(self.priorVersion, 10))
	}
	call := &evsCall{
		route: "POST /evs/v1/repos/{repo_id}/migrate", method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repo.repoId) + "/migrate?" + query.Encode(),
		repoId: self.repo.repoId, role: evsScopeAdmin,
		rawBody: &evsRawBody{byteCount: byteCount, contentType: "application/octet-stream", open: func() (io.ReadCloser, error) {
			return self.open(key)
		}},
	}
	return self.repo.client.retryRefusingNothing(ctx, func() error { return self.repo.client.http.callMessage(ctx, call, nil) })
}
