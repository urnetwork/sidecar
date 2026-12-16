//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"io"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Read at the original entry visit. An unavailable read still gives the decoder nil, as BodyBytes does.
func (options *sessionViewOptions) blobBody(entry *RecordReadEntry) *protocol.SessionBlobBody {
	var whole []byte
	if options.treeParts != nil && entry.BodyBlob != nil {
		var body *protocol.SessionBlobBody
		var summary *sessionPieceDigest
		whole, body, summary = sessionTreeBlobRead(entry)
		if summary != nil {
			if options.treeDigests == nil {
				options.treeDigests = map[*protocol.SessionBlobBody]*sessionPieceDigest{}
			}
			options.treeDigests[body] = summary
			return body
		}
	} else {
		whole = entry.BodyBytes()
	}
	body := &protocol.SessionBlobBody{}
	if proto.Unmarshal(whole, body) != nil {
		return nil
	}
	return body
}

// Read a stored body or its direct section in the same single pass as RecordStreamBytes.
// Use Blob.readAt's one closed check and its chunk cache, including the first and last partial
// chunks of a section. The reader owns the blob and may erase it. Only the cache is ours.
func sessionTreeBlobRead(entry *RecordReadEntry) ([]byte, *protocol.SessionBlobBody, *sessionPieceDigest) {
	var blob *Blob
	var offset int64
	switch source := entry.BodyBlob.(type) {
	case *Blob:
		blob = source
	case *blobSection:
		blob, _ = source.source.(*Blob)
		offset = source.offset
	}
	if blob == nil || blob != entry.CommittedBlob || !blob.stored {
		return entry.BodyBytes(), nil, nil
	}
	size := entry.BodyBlob.Size()
	if size <= recordBodyWholeByteCount || size > int64(DefaultRecordBodySettings().BlobByteCount)+sha256.BlockSize {
		return entry.BodyBytes(), nil, nil
	}
	if blob.closed.Load() {
		return nil, nil, nil
	}
	cache := blobChunkCache{index: -1}
	defer cache.release()
	var whole []byte
	var body *protocol.SessionBlobBody
	var summary *sessionPieceDigest
	digest := sha256.New()
	for read := int64(0); read < size; {
		at := offset + read
		chunk, err := cache.read(blob, int(at/blobChunkByteCount))
		if err != nil {
			return nil, nil, nil
		}
		chunk = chunk[at%blobChunkByteCount:]
		chunk = chunk[:min(int64(len(chunk)), size-read)]
		read += int64(len(chunk))
		if at == offset {
			var start int
			body, start = sessionTreeSinglePiece(chunk, size)
			if body == nil {
				// Keep this chunk and finish the original decode without a second read.
				whole = make([]byte, 0, size)
			} else {
				summary = &sessionPieceDigest{}
				chunk = chunk[start:]
			}
		}
		if summary == nil {
			whole = append(whole, chunk...)
		} else {
			summary.size += len(chunk)
			digest.Write(chunk)
		}
	}
	if summary != nil {
		digest.Sum(summary.sum[:0])
	}
	return whole, body, summary
}

// Recognize only the journal's deterministic one-piece encoding by comparing its entire prefix.
// One SHA-256 block covers the 36 metadata bytes, the content tag and length, and varint lookahead.
// The field walk sees the body's logical size but can read only the bytes already in this chunk.
func sessionTreeSinglePiece(first []byte, size int64) (*protocol.SessionBlobBody, int) {
	lead := first[:min(len(first), sha256.BlockSize)]
	probe := io.NewSectionReader(bytes.NewReader(lead), 0, size)
	var metaEnd, start, length int64
	err := recordSourceFields(probe, func(number protowire.Number, wireType protowire.Type, at int64, n int64) error {
		if number == recordSessionBlobContentField && wireType == protowire.BytesType {
			start, length = at, n
		} else {
			metaEnd = at + n
		}
		return nil
	})
	if err != nil || start+length != size || start > int64(len(lead)) || metaEnd > start ||
		length <= 0 || length > int64(DefaultRecordBodySettings().BlobByteCount) {
		return nil, 0
	}
	body := &protocol.SessionBlobBody{}
	if proto.Unmarshal(lead[:metaEnd], body) != nil || len(body.GetPartSha256()) != sha256.Size ||
		body.GetCount() != 1 || body.GetIndex() != 0 || len(body.GetContent()) != 0 || len(body.ProtoReflect().GetUnknown()) != 0 {
		return nil, 0
	}
	prefix, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, 0
	}
	prefix = protowire.AppendTag(prefix, recordSessionBlobContentField, protowire.BytesType)
	prefix = protowire.AppendVarint(prefix, uint64(length))
	if !bytes.Equal(prefix, lead[:start]) {
		return nil, 0
	}
	return body, int(start)
}
