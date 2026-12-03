//go:build !ios_extension

// A message on the send side streams (R-EVS-14, owner decision 815): §11's evs working set keeps no whole file over
// 1 MiB in RAM, and the iOS app's process to 4 MiB, while a send may carry 50 MiB. A message is built, rewritten and
// read back in blobs (blob.go), one budget an operation, in memory within it and past it in the sealed store in 64 KiB
// chunks, and handed on as a BlobSource read at offsets: to the sent copy's write, to each same-network deposit and to
// the outbox, each reading it again through a view (BlobSection, BlobConcat) rather than taking a copy. A header, at
// most mailHeaderMaxByteCount, is the one part of a message held whole, since its fields are rewritten.
//
// On every leg but the extension's, as a send is.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
)

// The most bytes of a message's header the send side holds to take it apart: ingest's walk's and BURNER's rules' 256
// KiB (MailParseSettings.HeaderMaxByteCount, MailBurnerHeadersSettings.HeaderMaxByteCount). A header that runs past it
// is refused where its fields are needed, never read whole.
const mailHeaderMaxByteCount = 256 * 1024

// A header past mailHeaderMaxByteCount: the fields a send rewrites cannot be found.
var errMailHeaderUnbounded = errors.New("mail: a header past its bound")

// The in-memory bytes the blobs of one send, forward or submission share: evs's delta base bound, 1 MiB, its client's
// where one is bound (EvsSettings.DeltaBaseMemoryByteCount).
func (self *MailClient) newBlobBudget() *BlobBudget {
	if binding, _, err := self.bound(); err == nil && binding.Evs != nil && binding.Evs.settings != nil {
		return binding.Evs.newBlobBudget()
	}
	return NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount)
}

// source's bytes from offset on, a view.
func mailSourceFrom(source BlobSource, offset int64) BlobSource {
	return BlobSection(source, offset, source.Size()-offset)
}

// source's SHA-256, read forward once a chunk at a time.
func mailSourceSha256(source BlobSource) ([]byte, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, reader); err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}

// The first byteCount bytes of source, all of it where it is shorter: the most a header's read holds.
func mailSourcePrefix(source BlobSource, byteCount int) ([]byte, error) {
	prefix := make([]byte, min(int64(byteCount), source.Size()))
	read, err := source.ReadAt(prefix, 0)
	if read == len(prefix) {
		return prefix, nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return nil, err
}

// Where a message's header ends in prefix, its first mailHeaderMaxByteCount and four bytes: the header's bytes through
// its last field's line end, and the offset of the blank line after it, which the body follows; a CRLF blank line,
// else a bare LF one. errMailHeaderUnbounded where the blank line stands past the bound or the message runs past prefix
// with none in it; found false for a message, wholly in prefix, with no blank line at all.
func mailHeaderSplit(prefix []byte, messageByteCount int64) (header []byte, blankAt int, found bool, err error) {
	for _, lineEnd := range []string{"\r\n", "\n"} {
		at := bytes.Index(prefix, []byte(lineEnd+lineEnd))
		if at < 0 {
			continue
		}
		if mailHeaderMaxByteCount < at {
			return nil, 0, false, errMailHeaderUnbounded
		}
		return prefix[:at+len(lineEnd)], at + len(lineEnd), true, nil
	}
	if int64(len(prefix)) < messageByteCount {
		return nil, 0, false, errMailHeaderUnbounded
	}
	return nil, 0, false, nil
}

// The header of message, at most mailHeaderMaxByteCount, and the offset its blank line starts at; found false for a
// message with no blank line, which is all header. errMailHeaderUnbounded past the bound.
func mailSourceHeader(message BlobSource) ([]byte, int64, bool, error) {
	prefix, err := mailSourcePrefix(message, mailHeaderMaxByteCount+4)
	if err != nil {
		return nil, 0, false, err
	}
	header, blankAt, found, err := mailHeaderSplit(prefix, message.Size())
	return header, int64(blankAt), found, err
}

// A reader of message's header alone, for a parser that stops at its end (net/mail, textproto): at most
// mailHeaderMaxByteCount and the blank line after it, so a header past the bound reads as one cut short. The caller
// closes it.
func mailHeaderReader(message BlobSource) *BlobReader {
	return NewBlobReader(BlobSection(message, 0, mailHeaderMaxByteCount+4))
}
