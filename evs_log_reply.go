// GET .../log retains §11.9's protobuf wire format and next_version paging. A full page of double signatures
// can exceed a mobile catch-up's entire budget. Read each EvsReadStatement separately, stopping at the requested
// range or a gap. Signed EvsPush bytes pass to the verifier exactly as received. On every leg.

package sidecar

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"

	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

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
	return readEvsLogPage(response.Body, maxBytes, limits)
}

// EvsLogReply's field 1 is a length-delimited EvsReadStatement and field 2 the next version. Skip unknown
// fields as proto.Unmarshal does, including groups, and bound both the wire bytes and the statement count.
// Each statement has the same upper bound as in a read frame. Only its signed bytes spend catch-up credit.
func readEvsLogPage(body io.Reader, maxBytes int64, limits evsLogPageLimits) (*protocol.EvsLogReply, bool, error) {
	format := DefaultEvsFormatSettings()
	source := &io.LimitedReader{R: body, N: min(maxBytes, math.MaxInt64-1) + 1}
	reader := bufio.NewReader(source)
	decode := protodelim.UnmarshalOptions{
		UnmarshalOptions: proto.UnmarshalOptions{DiscardUnknown: true},
		MaxSize:          int64(format.ReadFrameMaxByteCount),
	}
	reply := &protocol.EvsLogReply{}
	var groups []protowire.Number
	for {
		tag, err := binary.ReadUvarint(reader)
		if err == io.EOF && len(groups) == 0 && 0 < source.N {
			return reply, false, nil
		}
		number, kind := protowire.DecodeTag(tag)
		if err != nil || !number.IsValid() || source.N == 0 {
			return nil, false, fmt.Errorf("%w: a log page's framing", ErrEvsReplyInvalid)
		}
		switch {
		case len(groups) == 0 && number == 1 && kind == protowire.BytesType:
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
			statement := &protocol.EvsReadStatement{}
			if decode.UnmarshalFrom(reader, statement) != nil || source.N == 0 ||
				len(statement.GetStatement()) == 0 || format.StatementMaxByteCount < len(statement.GetStatement()) {
				return nil, false, fmt.Errorf("%w: a log page's statements", ErrEvsReplyInvalid)
			}
			if 0 < limits.through && limits.through < statement.GetVersion() {
				reply.NextVersion = 0
				return reply, false, nil
			}
			if limits.remaining != nil {
				size := int64(len(statement.GetStatement()))
				if *limits.remaining < size {
					return nil, true, nil
				}
				*limits.remaining -= size
			}
			reply.Statements = append(reply.Statements, statement)
			if 0 < limits.through && statement.GetVersion() == limits.through {
				reply.NextVersion = 0
				return reply, false, nil
			}
		case len(groups) == 0 && number == 2 && kind == protowire.VarintType:
			reply.NextVersion, err = binary.ReadUvarint(reader)
		case kind == protowire.VarintType:
			_, err = binary.ReadUvarint(reader)
		case kind == protowire.Fixed32Type:
			_, err = reader.Discard(4)
		case kind == protowire.Fixed64Type:
			_, err = reader.Discard(8)
		case kind == protowire.BytesType:
			var size uint64
			if size, err = binary.ReadUvarint(reader); err == nil {
				if math.MaxInt64 < size {
					return nil, false, ErrEvsReplyInvalid
				}
				_, err = io.CopyN(io.Discard, reader, int64(size))
			}
		case kind == protowire.StartGroupType && len(groups) < protowire.DefaultRecursionLimit:
			groups = append(groups, number)
		case kind == protowire.EndGroupType && 0 < len(groups) && groups[len(groups)-1] == number:
			groups = groups[:len(groups)-1]
		default:
			return nil, false, ErrEvsReplyInvalid
		}
		if err != nil {
			return nil, false, fmt.Errorf("%w: a log page cut short", ErrEvsReplyInvalid)
		}
	}
}
