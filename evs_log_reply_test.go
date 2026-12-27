// Double signatures fill a GET .../log answer beyond 4 MiB. Exercise the transport with a peer that only
// understands since, and the catch-up readers with a peer that honors limit. All data is synthetic.

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"testing"
	"testing/iotest"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A valid statement whose fields use all of the original 1,024 bytes. Sign a push with an unknown field and
// put the envelope's fields out of order so re-encoding either would change the received bytes.
func evsTestFullLogStatement(t *testing.T) []byte {
	t.Helper()
	signer := newEvsTestSigner("full log statement")
	built := evsTestBuiltInline(t, signer)
	room := DefaultEvsFormatSettings().StatementMaxByteCount - len(built.Statement.Bytes)
	// Two bytes each for the tag and length. The push body already has a two-byte length.
	if room < 128+4 {
		t.Fatalf("only %d bytes left for the signed extension", room)
	}
	body := protowire.AppendTag(bytes.Clone(built.Statement.Signed.GetBody()), 100, protowire.BytesType)
	body = protowire.AppendBytes(body, make([]byte, room-4))
	signed, err := signer.sign(evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	short := proto.CloneOf(signed)
	short.Signature = make([]byte, 64)
	if size := proto.Size(short); size != 1024 {
		t.Fatalf("the statement with its original signature length takes %d bytes", size)
	}
	wire := protoBytesField(6, nil, uint64(signed.GetType()))
	wire = append(wire, protoBytesField(4, signed.GetSignature(), 0)...)
	wire = append(wire, protoBytesField(2, signed.GetSignerId(), 0)...)
	wire = append(wire, protoBytesField(1, signed.GetBody(), 0)...)
	parsed, err := ParseEvsStatement(wire)
	if err != nil || len(wire) != 4334 {
		t.Fatalf("statement of %d bytes: %v", len(wire), err)
	}
	if err := parsed.Verify(signer.publicKey()); err != nil {
		t.Fatal(err)
	}
	return wire
}

// A response that records whether the client stopped reading before the end.
type evsTestLogBody struct {
	*bytes.Reader
	closed bool
}

// End the response without consuming any more of it.
func (self *evsTestLogBody) Close() error {
	self.closed = true
	return nil
}

// Inspect a head transcript after its complete fetch, without taking ownership of any caller's window.
func evsTestHeadLog(t *testing.T, client *EvsClient, read *EvsHeadRead, spent int64) ([]*protocol.EvsReadStatement, bool, error) {
	t.Helper()
	blob, gap, err := client.verifier.pageLog(t.Context(), read, spent)
	if err != nil || gap {
		if blob != nil {
			t.Fatal("partial head transcript escaped on gap or error")
		}
		return nil, gap, err
	}
	defer blob.Close()
	cursor := newEvsLogCursor(blob)
	defer cursor.reader.Close()
	input := &evsWalkInput{ctx: t.Context(), cursor: cursor, memory: read.Statements, fromVersion: read.FromVersion}
	var entries []*protocol.EvsReadStatement
	for _, entry := range input.each {
		entries = append(entries, entry)
	}
	return entries, false, input.err
}

// An unbounded replay accepts all 1,000 full-size statements unchanged even if the peer ignores limit.
// A head catch-up with just one statement left to spend closes early and returns only the gap.
func TestEvsLogReadsFullSignedPageInBoundedRequests(t *testing.T) {
	signed := evsTestFullLogStatement(t)
	var wire []byte
	var starts []int
	for i := range 1000 {
		starts = append(starts, len(wire))
		entry := &protocol.EvsReadStatement{Version: uint64(i + 1), Statement: signed}
		var err error
		wire, err = proto.MarshalOptions{}.MarshalAppend(wire, &protocol.EvsLogReply{Statements: []*protocol.EvsReadStatement{entry}})
		if err != nil {
			t.Fatal(err)
		}
	}
	client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	if int64(len(wire)) <= client.settings.ReplyMaxByteCount {
		t.Fatalf("page of %d bytes fits the buffered reader", len(wire))
	}
	var bodies []*evsTestLogBody
	client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		since, err := strconv.Atoi(request.URL.Query().Get("since"))
		if err != nil || since <= 0 || len(starts) < since {
			t.Fatalf("invalid since %d", since)
		}
		limit, err := strconv.Atoi(request.URL.Query().Get("limit"))
		if err != nil || limit <= 0 || client.settings.LogRequestStatementCount < limit {
			t.Fatalf("invalid limit %d", limit)
		}
		body := &evsTestLogBody{Reader: bytes.NewReader(wire[starts[since-1]:])}
		bodies = append(bodies, body)
		return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(body.Len()), Body: body}, nil
	})
	read := &EvsHeadRead{RepoId: evsTestId("repo"), RefId: evsTestId("ref main"), Head: &protocol.EvsHeadSummary{Version: 1000}}
	entries, err := client.readLog(t.Context(), read.RepoId, read.RefId, 1, read.Head.GetVersion())
	if err != nil || len(entries) != len(starts) {
		t.Fatalf("replay returned %d statements: %v", len(entries), err)
	}
	for i, entry := range entries {
		if entry.GetVersion() != uint64(i+1) || !bytes.Equal(entry.GetStatement(), signed) {
			t.Fatalf("changed statement at version %d", i+1)
		}
	}
	count := client.settings.LogRequestStatementCount
	if len(bodies) != (len(starts)+count-1)/count || bodies[0].Len() == 0 {
		t.Fatalf("replay failed to split the answer into pages of %d statements", count)
	}
	for _, body := range bodies {
		if !body.closed {
			t.Fatal("replay left a response open")
		}
	}
	bodies = nil
	spent := client.settings.CatchUpByteCount - int64(len(signed))
	entries, gap, err := evsTestHeadLog(t, client, read, spent)
	if err != nil || !gap || len(entries) != 0 || len(bodies) != 1 || !bodies[0].closed || bodies[0].Len() < len(wire)/2 {
		t.Fatalf("head catch-up returned %d entries, gap %t, %d responses: %v", len(entries), gap, len(bodies), err)
	}
}

// The allowance counts the exact signed bytes across pages. A cached head before the requested version
// allows a subscriber to ask for the next version, which still spends the same allowance.
func TestEvsLogCatchUpChargesOnlySignedBytesAcrossPages(t *testing.T) {
	signed := evsTestFullLogStatement(t)
	requests := 0
	cached := false
	client := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests += 1
		since, err := strconv.ParseUint(request.URL.Query().Get("since"), 10, 64)
		if err != nil || since < 1 || 2 < since || request.URL.Query().Get("limit") != "1" {
			t.Fatalf("unexpected log query %v", request.URL.Query())
		}
		reply := &protocol.EvsLogReply{Statements: []*protocol.EvsReadStatement{{Version: since, Statement: signed}}}
		if !cached && since == 1 {
			reply.NextVersion = 2
		}
		wire, err := proto.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		writer.Write(wire)
	}), newEvsTestStore(t)).client
	client.settings.LogRequestStatementCount = 1
	read := &EvsHeadRead{RepoId: evsTestId("repo"), RefId: evsTestId("ref main"), Head: &protocol.EvsHeadSummary{Version: 2}}
	spent := client.settings.CatchUpByteCount - int64(2*len(signed))
	entries, gap, err := evsTestHeadLog(t, client, read, spent)
	if err != nil || gap || len(entries) != 2 || requests != 2 {
		t.Fatalf("exact allowance returned %d entries, gap %t, %d requests: %v", len(entries), gap, requests, err)
	}
	entries, gap, err = evsTestHeadLog(t, client, read, spent+1)
	if err != nil || !gap || len(entries) != 0 || requests != 4 {
		t.Fatalf("one byte short returned %d entries, gap %t, %d requests: %v", len(entries), gap, requests, err)
	}
	entries, gap, err = evsTestHeadLog(t, client, read, client.settings.CatchUpByteCount)
	if err != nil || !gap || len(entries) != 0 || requests != 4 {
		t.Fatalf("exhausted allowance returned %d entries, gap %t, %d requests: %v", len(entries), gap, requests, err)
	}
	cached = true
	client.settings.CatchUpByteCount = int64(2*len(signed)) - 1
	key := evsRefKey{repoId: read.RepoId, refId: read.RefId}
	walked, gap, err := client.subscriber.walkLog(t.Context(), key, 0, read.FromChain, 2)
	if err != nil || !gap || len(walked) != 0 || requests != 6 {
		t.Fatalf("subscriber returned %d entries, gap %t, %d requests: %v", len(walked), gap, requests, err)
	}
}

// Unknown fields may surround either known field. Count and wire limits still apply, including when a
// chunked transport omits the content length. A bad envelope must never become a catch-up gap.
func TestEvsLogReplyFramingAndBounds(t *testing.T) {
	reply := &protocol.EvsLogReply{NextVersion: 8, Statements: []*protocol.EvsReadStatement{{Version: 7, Statement: []byte("push")}}}
	wire, err := proto.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	unknown := []byte{0x1b, 0x10, 0x01, 0x1c, 0x22, 0x01, 0x00}
	wire = append(wire, unknown...)
	got, gap, err := readEvsLogPage(bytes.NewReader(wire), int64(len(wire)), evsLogPageLimits{})
	if err != nil || gap || !proto.Equal(reply, got) {
		t.Fatalf("valid log reply with unknown fields: %v %t %v", got, gap, err)
	}
	tooLarge := make([]byte, DefaultEvsFormatSettings().StatementMaxByteCount+1)
	oversize := protoBytesField(1, protoBytesField(2, tooLarge, 0), 0)
	for name, body := range map[string][]byte{
		"wire cap":       append(bytes.Clone(wire), 0x28, 1),
		"cut statement":  {0x0a, 0x02, 0x08},
		"cut cursor":     {0x10, 0x80},
		"unclosed group": {0x1b},
		"oversized push": oversize,
		"empty":          {0x0a, 0x00},
		"count":          bytes.Repeat([]byte{0x0a, 0x03, 0x12, 0x01, 0x01}, 1001),
	} {
		limit := int64(len(body))
		if name == "wire cap" {
			limit = int64(len(wire))
		}
		if got, gap, err := readEvsLogPage(bytes.NewReader(body), limit, evsLogPageLimits{}); got != nil || gap || !errors.Is(err, ErrEvsReplyInvalid) {
			t.Errorf("%s returned a page %t, gap %t, error %v", name, got != nil, gap, err)
		}
	}
}

// An earlier duplicate has spent its signed bytes even though the last occurrence wins. With one byte
// short, the caller gets a gap and no byte of the next payload has been read from the response body.
func TestEvsLogReplyChecksCreditBeforeReadingSignedBytes(t *testing.T) {
	signed := evsTestFullLogStatement(t)
	first := []byte("earlier")
	entry := protoBytesField(2, first, 0)
	entry = append(entry, protoBytesField(1, nil, 2)...)
	entry = append(entry, protoBytesField(3, []byte("unknown"), 0)...)
	entry = append(entry, protoBytesField(2, signed, 0)...)
	last := protoBytesField(1, nil, 7)
	wire := protoBytesField(1, append(entry, last...), 0)
	total := int64(len(first) + len(signed))
	body := bytes.NewReader(wire)
	remaining := total - 1
	limits := evsLogPageLimits{remaining: &remaining}
	got, gap, err := readEvsLogPage(body, int64(len(wire)), limits)
	if err != nil || !gap || got != nil || remaining != int64(len(signed)-1) || body.Len() != len(signed)+len(last) {
		t.Fatalf("one short, page %t, gap %t, error %v, credit %d, unread %d", got != nil, gap, err, remaining, body.Len())
	}
	remaining = total
	body.Reset(wire)
	got, gap, err = readEvsLogPage(body, int64(len(wire)), limits)
	want := &protocol.EvsLogReply{}
	if decodeErr := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, want); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if err != nil || gap || remaining != 0 || body.Len() != 0 || !proto.Equal(got, want) {
		t.Fatalf("exact, gap %t, error %v, credit %d, unread %d", gap, err, remaining, body.Len())
	}
	// A short body after a valid length spends only what was read before the I/O error.
	remaining = total
	body.Reset(wire[:len(wire)-len(last)-2])
	got, gap, err = readEvsLogPage(body, int64(len(wire)), limits)
	if !errors.Is(err, ErrEvsReplyInvalid) || gap || got != nil || remaining != 2 {
		t.Fatalf("cut short, page %t, gap %t, error %v, credit %d", got != nil, gap, err, remaining)
	}
}

// GET .../log has its own wire limit. An extension on a statement need not fit a POST .../read frame.
func TestEvsLogReplySkipsLargeStatementExtension(t *testing.T) {
	entry := protoBytesField(3, make([]byte, DefaultEvsFormatSettings().ReadFrameMaxByteCount+1), 0)
	entry = append(entry, protoBytesField(2, []byte("push"), 0)...)
	entry = append(entry, protoBytesField(1, nil, 1)...)
	wire := protoBytesField(1, entry, 0)
	remaining := int64(4)
	got, gap, err := readEvsLogPage(bytes.NewReader(wire), int64(len(wire)), evsLogPageLimits{remaining: &remaining})
	if err != nil || gap || remaining != 0 || len(got.GetStatements()) != 1 || string(got.Statements[0].GetStatement()) != "push" {
		t.Fatalf("large extension, gap %t, error %v, credit %d", gap, err, remaining)
	}
}

// A log page whose answers all end before their length says what ended them, and is a lost answer and no malformed one:
// a caller tells a cut connection from a store that answers wrong. A page that comes whole after one that was cut costs
// the reader's credit once.
func TestEvsLogReplyCutShortKeepsItsCause(t *testing.T) {
	wire, err := proto.Marshal(&protocol.EvsLogReply{Statements: []*protocol.EvsReadStatement{{Version: 1, Statement: []byte("push")}}})
	if err != nil {
		t.Fatal(err)
	}
	client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	cuts, count := client.http.settings.ReadRetryCount+1, 0
	client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		count += 1
		var body io.Reader = bytes.NewReader(wire)
		if count <= cuts {
			// as net/http reads a connection that closed before the length its answer stated
			body = io.MultiReader(bytes.NewReader(wire[:len(wire)-2]), iotest.ErrReader(io.ErrUnexpectedEOF))
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: int64(len(wire)), Body: io.NopCloser(body), Request: request}, nil
	})
	page, gap, err := client.http.logPage(t.Context(), NewId(), NewId(), 1, evsLogPageLimits{})
	failure := storeTransportFailure{}
	if page != nil || gap || errors.Is(err, ErrEvsReplyInvalid) || !errors.Is(err, ErrEvsReplyCut) || !errors.As(err, &failure) ||
		!errors.Is(err, io.ErrUnexpectedEOF) || count != cuts {
		t.Fatalf("a cut page answered %v, %t, %v after %d requests", page, gap, err, count)
	}
	cuts, count = 1, 0
	remaining := int64(6)
	page, gap, err = client.http.logPage(t.Context(), NewId(), NewId(), 1, evsLogPageLimits{remaining: &remaining})
	if err != nil || gap || len(page.GetStatements()) != 1 || remaining != 2 || count != 2 {
		t.Fatalf("a page after one that was cut: %v, %t, %v after %d requests, credit %d", page, gap, err, count, remaining)
	}
}
