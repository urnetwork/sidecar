// GET .../log retains §11.9's protobuf wire format and next_version paging. A full page of double signatures
// can exceed a mobile catch-up's entire budget. Read each EvsReadStatement separately, stopping at the requested
// range or a gap. Signed EvsPush bytes pass to the verifier exactly as received. On every leg.

package sidecar

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
)

// A single reader's stopping points. Zero through or count leaves that limit open. A nil remaining allows
// the whole range, as for replay. Head and subscription catch-up share their remaining bytes across pages.
type evsLogPageLimits struct {
	through   uint64
	count     int
	remaining *int64
}

// One page of the ref's signed statements from since. A gap discards the partial page and closes the response
// immediately. The caller decides whether a cached head warrants asking again at the following version.
func (self *evsHttp) logPage(ctx context.Context, repoId Id, refId Id, since uint64, limits evsLogPageLimits) (*protocol.EvsLogReply, bool, error) {
	call := &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}/log",
		method: http.MethodGet,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + "/log?ref=" + evsUrlId(refId) + "&since=" + strconv.FormatUint(since, 10),
		repoId: repoId,
		role:   evsScopeRead,
		retry:  true,
	}
	return self.streamLogPage(ctx, call, limits)
}

// Request a bounded page. A smaller remaining allowance reduces the request toward the end of catch-up.
// Only the exact signed sizes decide whether the range fits. A peer may ignore the count and serve more.
func (self *evsHttp) streamLogPage(ctx context.Context, call *evsCall, limits evsLogPageLimits) (*protocol.EvsLogReply, bool, error) {
	format := DefaultEvsFormatSettings()
	count := min(self.settings.LogRequestStatementCount, format.LogReplyMaxStatementCount)
	if 0 < limits.count {
		count = min(count, limits.count)
	}
	if limits.remaining != nil {
		count = int(min(int64(count), max(1, *limits.remaining/int64(format.StatementMaxByteCount))))
	}
	// Also enforce the page size locally. A peer without limit support may send a full 1,000 entries.
	limits.count = count
	request := *call
	request.path += "&limit=" + strconv.Itoa(count)
	response, err := self.send(ctx, &request)
	if err != nil {
		return nil, false, err
	}
	defer response.Body.Close()
	maxBytes := self.settings.LogReplyMaxByteCount
	if maxBytes < response.ContentLength {
		return nil, false, fmt.Errorf("%w: a log page past %d bytes", ErrEvsReplyInvalid, maxBytes)
	}
	if 0 < response.ContentLength {
		maxBytes = response.ContentLength
	}
	body := &evsLogBody{Reader: response.Body}
	page, gap, err := readEvsLogPage(body, maxBytes, limits)
	if err != nil && body.failure != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, storeTransportFailure{
			error: fmt.Errorf("%w: %s: the answer was cut short", ErrEvsReplyInvalid, call.route), cause: body.failure,
		}
	}
	return page, gap, err
}

// A log page's body, which keeps what ended it before its end: the page's reader sees only bytes that stop, and a lost
// answer is no malformed one.
type evsLogBody struct {
	io.Reader
	failure error
}

// Reads on, and keeps an error other than the end.
func (self *evsLogBody) Read(p []byte) (int, error) {
	n, err := self.Reader.Read(p)
	if err != nil && err != io.EOF {
		self.failure = err
	}
	return n, err
}

// A reader confined to one protobuf message. Read varints without a buffered reader so even the first
// signed byte remains in the response body until we know there is credit for the whole field.
type evsLogWireReader struct {
	io.LimitedReader
	scratch [1]byte
}

// Reads exactly one byte of a tag, length or other varint.
func (self *evsLogWireReader) ReadByte() (byte, error) {
	_, err := io.ReadFull(&self.LimitedReader, self.scratch[:])
	return self.scratch[0], err
}

// The next top-level varint or bytes field. Returns the varint or length, leaving the bytes unread.
// Neither message uses fixed fields or groups. Skip them as the protobuf decoder does, including its
// distinction between a message's field numbers and those that ConsumeTag accepts inside unknown groups.
func (self *evsLogWireReader) next() (protowire.Number, protowire.Type, uint64, error) {
	var groups []protowire.Number
	for {
		tag, err := binary.ReadUvarint(self)
		if err == io.EOF && len(groups) == 0 {
			return 0, 0, 0, io.EOF
		}
		number, kind := protowire.DecodeTag(tag)
		if err != nil || number < protowire.MinValidNumber || len(groups) == 0 && !number.IsValid() {
			return 0, 0, 0, ErrEvsReplyInvalid
		}
		var skip int64
		switch kind {
		case protowire.VarintType, protowire.BytesType:
			value, err := binary.ReadUvarint(self)
			if err != nil || kind == protowire.BytesType && uint64(self.N) < value {
				return 0, 0, 0, ErrEvsReplyInvalid
			}
			if len(groups) == 0 {
				return number, kind, value, nil
			}
			if kind == protowire.BytesType {
				skip = int64(value)
			}
		case protowire.Fixed32Type:
			skip = 4
		case protowire.Fixed64Type:
			skip = 8
		case protowire.StartGroupType:
			// ConsumeFieldValue admits the outer group and DefaultRecursionLimit groups below it.
			if protowire.DefaultRecursionLimit+1 <= len(groups) {
				return 0, 0, 0, ErrEvsReplyInvalid
			}
			groups = append(groups, number)
		case protowire.EndGroupType:
			if len(groups) == 0 || groups[len(groups)-1] != number {
				return 0, 0, 0, ErrEvsReplyInvalid
			}
			groups = groups[:len(groups)-1]
		default:
			return 0, 0, 0, ErrEvsReplyInvalid
		}
		if 0 < skip {
			if _, err := io.CopyN(io.Discard, self, skip); err != nil {
				return 0, 0, 0, ErrEvsReplyInvalid
			}
		}
	}
}

// Within one EvsReadStatement the final version and final bytes field win, in either order. Every
// occurrence of the signed field spends the bytes actually fetched, even when a later one replaces it.
// An unknown extension can be large. Skip it without allocating a frame.
func readEvsLogStatement(body io.Reader, length int64, maxSigned int, remaining *int64) (*protocol.EvsReadStatement, bool, error) {
	reader := &evsLogWireReader{LimitedReader: io.LimitedReader{R: body, N: length}}
	statement := &protocol.EvsReadStatement{}
	for 0 < reader.N {
		number, kind, value, err := reader.next()
		if err == io.EOF && reader.N == 0 {
			break
		}
		if err != nil {
			return nil, false, ErrEvsReplyInvalid
		}
		switch {
		case number == 1 && kind == protowire.VarintType:
			statement.Version = value
		case number == 2 && kind == protowire.BytesType:
			size := int64(value)
			if remaining != nil && *remaining < size {
				if int64(maxSigned) < size {
					return nil, false, ErrEvsReplyInvalid
				}
				return nil, true, nil
			}
			var consumed int64
			if int64(maxSigned) < size {
				// Only a later replacement could make this entry valid.
				statement.Statement = nil
				consumed, err = io.CopyN(io.Discard, reader, size)
			} else {
				statement.Statement = make([]byte, size)
				var n int
				n, err = io.ReadFull(reader, statement.Statement)
				consumed = int64(n)
			}
			if remaining != nil {
				*remaining -= consumed
			}
			if err != nil {
				return nil, false, ErrEvsReplyInvalid
			}
		case kind == protowire.BytesType:
			if _, err := io.CopyN(io.Discard, reader, int64(value)); err != nil {
				return nil, false, ErrEvsReplyInvalid
			}
		}
	}
	if len(statement.GetStatement()) == 0 {
		return nil, false, ErrEvsReplyInvalid
	}
	return statement, false, nil
}

// EvsLogReply's field 1 is a length-delimited EvsReadStatement and field 2 the next version. One
// extra byte distinguishes an exact fit from a chunked response that crossed the wire limit.
func readEvsLogPage(body io.Reader, maxBytes int64, limits evsLogPageLimits) (*protocol.EvsLogReply, bool, error) {
	format := DefaultEvsFormatSettings()
	reader := &evsLogWireReader{LimitedReader: io.LimitedReader{R: body, N: min(maxBytes, math.MaxInt64-1) + 1}}
	reply := &protocol.EvsLogReply{}
	for {
		number, kind, value, err := reader.next()
		if err == io.EOF && 0 < reader.N {
			return reply, false, nil
		}
		if err != nil || reader.N == 0 || kind == protowire.BytesType && uint64(reader.N) <= value {
			return nil, false, fmt.Errorf("%w: a log page's framing", ErrEvsReplyInvalid)
		}
		switch {
		case number == 1 && kind == protowire.BytesType:
			if format.LogReplyMaxStatementCount <= len(reply.Statements) {
				return nil, false, fmt.Errorf("%w: too many log statements", ErrEvsReplyInvalid)
			}
			if 0 < limits.count && limits.count <= len(reply.Statements) {
				// Continue at the first version we haven't consumed. No need to read this statement's body.
				last := reply.Statements[len(reply.Statements)-1].GetVersion()
				if last == math.MaxUint64 {
					return nil, false, ErrEvsReplyInvalid
				}
				reply.NextVersion = last + 1
				return reply, false, nil
			}
			statement, gap, err := readEvsLogStatement(reader, int64(value), format.StatementMaxByteCount, limits.remaining)
			if err != nil || gap {
				return nil, gap, err
			}
			if 0 < limits.through && limits.through < statement.GetVersion() {
				reply.NextVersion = 0
				return reply, false, nil
			}
			reply.Statements = append(reply.Statements, statement)
			if 0 < limits.through && statement.GetVersion() == limits.through {
				reply.NextVersion = 0
				return reply, false, nil
			}
		case number == 2 && kind == protowire.VarintType:
			reply.NextVersion = value
		case kind == protowire.BytesType:
			if _, err := io.CopyN(io.Discard, reader, int64(value)); err != nil {
				return nil, false, ErrEvsReplyInvalid
			}
		}
	}
}
