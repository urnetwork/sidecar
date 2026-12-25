//go:build !sidecar_http && !ios_extension

// SmtpProofStream against a scripted edge on a pipe: every field of a part and every octet of its proof reach the edge
// in part records and nothing else does, the TLS records on either side pass untouched, the SHTS rides its own record,
// each answer's code means what §14.5 gives it, a refusal that comes while a part goes out stops the part and is its
// reason, and an edge outside the protocol, or one that never answers, ends the call rather than holds it.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
)

func testSmtpProofPart(proofByteCount int) *SmtpProofPart {
	proof := make([]byte, proofByteCount)
	for i := range proof {
		proof[i] = byte(i * 31)
	}
	return &SmtpProofPart{
		SendId:            []byte("not the stream's"),
		Index:             3,
		Mode:              uint32(SmtpModeBdat),
		FirstRecord:       7,
		LastRecord:        9,
		Proof:             proof,
		Last:              true,
		ServerRecordCount: 4,
		Records:           [][]byte{{0x17, 0x03, 0x03, 0x00, 0x01, 0xaa}, {0x17, 0x03, 0x03, 0x00, 0x01, 0xbb}},
		KeyCommitment:     bytes.Repeat([]byte{0xc0}, 64),
		ReplyCount:        5,
		HeaderRecordCount: 2,
		Carry:             bytes.Repeat([]byte{0xca}, 64),
	}
}

// The edge's end of a stream under test. Its reads and writes fail the test only through what it returns, since they
// run beside the call they answer.
type testSmtpProofEdge struct {
	conn net.Conn
}

// The next whole record.
func (self *testSmtpProofEdge) next() ([]byte, error) {
	header := make([]byte, SmtpProofRecordHeaderByteCount)
	if _, err := io.ReadFull(self.conn, header); err != nil {
		return nil, err
	}
	record := append(header, make([]byte, binary.BigEndian.Uint16(header[3:]))...)
	_, err := io.ReadFull(self.conn, record[SmtpProofRecordHeaderByteCount:])
	return record, err
}

// Reads one part, its proof as long as its head says, from part records alone.
func (self *testSmtpProofEdge) part() (*SmtpProofPart, error) {
	gathered := []byte{}
	for {
		record, err := self.next()
		if err != nil {
			return nil, err
		}
		recordType, payload, err := DecodeSmtpProofRecord(record)
		if err != nil {
			return nil, err
		}
		if recordType != SmtpProofRecordPart {
			return nil, errors.New("a record of another type inside a part")
		}
		gathered = append(gathered, payload...)
		part, byteCount, err := TakeSmtpProofPartHead(gathered, 64*1024)
		if err != nil {
			return nil, err
		}
		if part == nil || len(gathered)-byteCount < int(part.ProofByteCount) {
			continue
		}
		part.Proof = gathered[byteCount:]
		return part, nil
	}
}

func (self *testSmtpProofEdge) answerPart(code uint32, retryAfterMs uint32) error {
	record, err := EncodeSmtpProofResultRecord(&protocol.SmtpProofResult{Code: code, RetryAfterMs: retryAfterMs})
	if err != nil {
		return err
	}
	_, err = self.conn.Write(record)
	return err
}

var testSmtpProofSendId = bytes.Repeat([]byte{0x5e}, SmtpSendIdByteCount)

// A stream whose far end runs edge, joined at the test's end, where what edge returned fails the test.
func newTestSmtpProofStream(t *testing.T, settings *SmtpSenderSettings, edge func(edge *testSmtpProofEdge) error) *SmtpProofStream {
	t.Helper()
	if settings == nil {
		settings = DefaultSmtpSenderSettings()
	}
	sidecarEnd, edgeEnd := net.Pipe()
	stream := NewSmtpProofStream(sidecarEnd, testSmtpProofSendId, settings, nil)
	served := make(chan error, 1)
	go func() { served <- edge(&testSmtpProofEdge{conn: edgeEnd}) }()
	t.Cleanup(func() {
		stream.Close()
		edgeEnd.Close()
		if err := <-served; err != nil {
			t.Errorf("the edge: %v", err)
		}
	})
	return stream
}

// A TLS record of byteCount octets of payload.
func testSmtpTlsRecord(fill byte, byteCount int) []byte {
	record := []byte{23, 3, 3, byte(byteCount >> 8), byte(byteCount)}
	return append(record, bytes.Repeat([]byte{fill}, byteCount)...)
}

func TestSmtpProofStreamCarriesAWholePart(t *testing.T) {
	// 164 octets, a head and proof inside one record; then sizes at and around a record's payload; then megabytes
	for _, proofByteCount := range []int{0, 1, 164, SmtpProofRecordPayloadMaxByteCount, SmtpProofRecordPayloadMaxByteCount + 1, 3*1024*1024 + 17} {
		sent := testSmtpProofPart(proofByteCount)
		got := make(chan *SmtpProofPart, 1)
		stream := newTestSmtpProofStream(t, nil, func(edge *testSmtpProofEdge) error {
			part, err := edge.part()
			if err != nil {
				return err
			}
			got <- part
			return edge.answerPart(uint32(protocol.SmtpProofCode_SMTP_PROOF_OK), 0)
		})
		if err := stream.SubmitPart(context.Background(), sent); err != nil {
			t.Fatalf("%d octets: %v", proofByteCount, err)
		}
		part := <-got
		if !bytes.Equal(part.Proof, sent.Proof) {
			t.Fatalf("%d octets: %d came", proofByteCount, len(part.Proof))
		}
		// the stream's send_id stands for the part's
		if !bytes.Equal(part.SendId, testSmtpProofSendId) {
			t.Errorf("send_id %x", part.SendId)
		}
		part.SendId, part.Proof = nil, nil
		want := *sent
		want.SendId, want.Proof = nil, nil
		gotHead, err := EncodeSmtpProofPartHead(nil, part)
		if err != nil {
			t.Fatal(err)
		}
		wantHead, err := EncodeSmtpProofPartHead(nil, &want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotHead, wantHead) {
			t.Errorf("a part of %+v, want %+v", part, want)
		}
	}
}

// Each field of SmtpProof but the proof is in a part's head, so a field added to the message and forgotten here fails.
func TestSmtpProofPartHeadHoldsEveryField(t *testing.T) {
	head, err := EncodeSmtpProofPartHead(testSmtpProofSendId, testSmtpProofPart(164))
	if err != nil {
		t.Fatal(err)
	}
	message := &protocol.SmtpProof{}
	if err := proto.Unmarshal(head[SmtpProofPartPrefixByteCount:], message); err != nil {
		t.Fatal(err)
	}
	fields := message.ProtoReflect().Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if message.ProtoReflect().Has(field) == (field.Name() == protoreflect.Name("proof")) {
			t.Errorf("the field %s", field.Name())
		}
	}
}

func TestSmtpProofPartHeadIsReadStrictly(t *testing.T) {
	head, err := EncodeSmtpProofPartHead(testSmtpProofSendId, testSmtpProofPart(164))
	if err != nil {
		t.Fatal(err)
	}
	for length := range len(head) {
		if part, _, err := TakeSmtpProofPartHead(head[:length], len(head)); part != nil || err != nil {
			t.Fatalf("%d of %d octets gave %v, %v", length, len(head), part, err)
		}
	}
	part, byteCount, err := TakeSmtpProofPartHead(append(bytes.Clone(head), 1, 2, 3), len(head))
	if err != nil || part == nil || byteCount != len(head) || part.ProofByteCount != 164 {
		t.Fatalf("a whole head gave %v, %d, %v", part, byteCount, err)
	}
	withProof, err := proto.Marshal(&protocol.SmtpProof{SendId: testSmtpProofSendId, Proof: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	for name, octets := range map[string][]byte{
		// refused from its length, though no octet of the head has come
		"past the bound":      binary.BigEndian.AppendUint32(nil, 1025),
		"the longest length":  binary.BigEndian.AppendUint32(nil, 0xffffffff),
		"empty":               binary.BigEndian.AppendUint32(nil, 0),
		"no message":          append(binary.BigEndian.AppendUint32(nil, 3), 0xff, 0xff, 0xff),
		"a proof in the head": append(binary.BigEndian.AppendUint32(nil, uint32(len(withProof))), withProof...),
	} {
		if part, _, err := TakeSmtpProofPartHead(octets, 1024); part != nil || !errors.Is(err, ErrSmtpProofRecord) {
			t.Errorf("%s: %v, %v", name, part, err)
		}
	}
}

func TestSmtpProofRecordsAreReadStrictly(t *testing.T) {
	record, err := EncodeSmtpProofRecord(SmtpProofRecordPart, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	recordType, payload, err := DecodeSmtpProofRecord(record)
	if err != nil || recordType != SmtpProofRecordPart || string(payload) != "payload" || !IsSmtpProofRecord(record) {
		t.Fatalf("%#x %q %v", recordType, payload, err)
	}
	if _, err := EncodeSmtpProofRecord(SmtpProofRecordPart, make([]byte, SmtpProofRecordPayloadMaxByteCount+1)); !errors.Is(err, ErrSmtpProofRecord) {
		t.Errorf("a payload past the bound: %v", err)
	}
	changed := func(at int, value byte) []byte {
		other := bytes.Clone(record)
		other[at] = value
		return other
	}
	for name, octets := range map[string][]byte{
		"a type never assigned": changed(0, 0xf4),
		"a TLS version":         append([]byte{0xf1, 3, 3}, record[3:]...),
		"a longer length":       changed(4, 8),
		"a shorter length":      changed(4, 6),
		"no header":             record[:4],
		"a payload too long":    append([]byte{0xf1, 0x55, 0x52, 0x40, 0x01}, make([]byte, 0x4001)...),
	} {
		if _, _, err := DecodeSmtpProofRecord(octets); !errors.Is(err, ErrSmtpProofRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// every type TLS assigns, 20 to 24, is its own
	for recordType := range uint8(0x80) {
		if IsSmtpProofRecord([]byte{recordType, 3, 3, 0, 0}) {
			t.Errorf("the TLS type %d taken for a proof's", recordType)
		}
	}
}

// The TLS client's octets and the edge's TLS records pass both ways, a part and its answer between them, and a Read
// never sees an answer's octet.
func TestSmtpProofStreamPassesTlsRecordsAroundAPart(t *testing.T) {
	toEdge, before, between := testSmtpTlsRecord(1, 300), testSmtpTlsRecord(2, 16*1024+256), testSmtpTlsRecord(3, 40)
	part := testSmtpProofPart(50_000)
	stream := newTestSmtpProofStream(t, nil, func(edge *testSmtpProofEdge) error {
		if record, err := edge.next(); err != nil || !bytes.Equal(record, toEdge) {
			return errors.Join(err, errors.New("not the TLS client's record"))
		}
		if _, err := edge.conn.Write(before); err != nil {
			return err
		}
		if _, err := edge.part(); err != nil {
			return err
		}
		if _, err := edge.conn.Write(between); err != nil {
			return err
		}
		if err := edge.answerPart(uint32(protocol.SmtpProofCode_SMTP_PROOF_OK), 0); err != nil {
			return err
		}
		return edge.conn.Close()
	})
	if _, err := stream.Write(toEdge); err != nil {
		t.Fatal(err)
	}
	if err := stream.SubmitPart(context.Background(), part); err != nil {
		t.Fatal(err)
	}
	// what came before the answer waited for its reader, in order, and then the stream's end
	got, err := io.ReadAll(stream)
	if err != nil || !bytes.Equal(got, append(bytes.Clone(before), between...)) {
		t.Fatalf("%d octets read, %v", len(got), err)
	}
}

func TestSmtpProofStreamDisclosesShts(t *testing.T) {
	shts := bytes.Repeat([]byte{0x33}, 32)
	for _, c := range []struct {
		code protocol.SmtpHandshakeCode
		want error
	}{
		{code: protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_OK},
		{code: protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_INVALID, want: ErrSmtpProofRefused},
		{code: protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_CODE_UNSPECIFIED, want: errSmtpProofAnswer},
		{code: 9, want: errSmtpProofAnswer},
	} {
		stream := newTestSmtpProofStream(t, nil, func(edge *testSmtpProofEdge) error {
			record, err := edge.next()
			if err != nil {
				return err
			}
			recordType, payload, err := DecodeSmtpProofRecord(record)
			handshake := &protocol.SmtpHandshake{}
			if err != nil || recordType != SmtpProofRecordHandshake || proto.Unmarshal(payload, handshake) != nil ||
				!bytes.Equal(handshake.GetSendId(), testSmtpProofSendId) || !bytes.Equal(handshake.GetShts(), shts) {
				return errors.New("not the handshake's record")
			}
			answer, err := EncodeSmtpHandshakeResultRecord(&protocol.SmtpHandshakeResult{Code: uint32(c.code)})
			if err != nil {
				return err
			}
			_, err = edge.conn.Write(answer)
			return err
		})
		if err := stream.DiscloseShts(context.Background(), shts); !errors.Is(err, c.want) {
			t.Errorf("code %d: %v, want %v", c.code, err, c.want)
		}
	}
}

// OK takes the part, INVALID is the edge's refusal, TRY_LATER and QUOTA hold the mail for the time the edge names, and
// a code of 0 or past the enum is the protocol's error.
func TestSmtpProofStreamReadsEachAnswer(t *testing.T) {
	for _, c := range []struct {
		code uint32
		want error
		hold *SmtpProofHold
	}{
		{code: uint32(protocol.SmtpProofCode_SMTP_PROOF_OK)},
		{code: uint32(protocol.SmtpProofCode_SMTP_PROOF_INVALID), want: ErrSmtpProofRefused},
		{code: uint32(protocol.SmtpProofCode_SMTP_PROOF_TRY_LATER), hold: &SmtpProofHold{RetryAfter: 1500 * time.Millisecond, PartIndex: 3}},
		{code: uint32(protocol.SmtpProofCode_SMTP_PROOF_QUOTA), hold: &SmtpProofHold{Quota: true, RetryAfter: 1500 * time.Millisecond, PartIndex: 3}},
		{code: 0, want: errSmtpProofAnswer},
		{code: 99, want: errSmtpProofAnswer},
	} {
		stream := newTestSmtpProofStream(t, nil, func(edge *testSmtpProofEdge) error {
			if _, err := edge.part(); err != nil {
				return err
			}
			return edge.answerPart(c.code, 1500)
		})
		err := stream.SubmitPart(context.Background(), testSmtpProofPart(164))
		if c.hold != nil {
			var hold *SmtpProofHold
			if !errors.As(err, &hold) || *hold != *c.hold || errors.Is(err, ErrSmtpProofRefused) {
				t.Errorf("code %d: %v", c.code, err)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("code %d: %v, want %v", c.code, err, c.want)
		}
	}
}

// An edge that refuses a part from its head answers and closes with megabytes still to come: the part stops there and
// the refusal is its reason, whether the answer was read before a write failed or after.
func TestSmtpProofStreamStopsAPartItsHeadRefused(t *testing.T) {
	part := testSmtpProofPart(8 * 1024 * 1024)
	for _, c := range []struct {
		code  protocol.SmtpProofCode
		check func(err error) bool
	}{
		{code: protocol.SmtpProofCode_SMTP_PROOF_INVALID, check: func(err error) bool { return errors.Is(err, ErrSmtpProofRefused) }},
		{code: protocol.SmtpProofCode_SMTP_PROOF_QUOTA, check: func(err error) bool {
			var hold *SmtpProofHold
			return errors.As(err, &hold) && hold.Quota
		}},
		// a part taken before its end is no answer an edge can give
		{code: protocol.SmtpProofCode_SMTP_PROOF_OK, check: func(err error) bool { return errors.Is(err, errSmtpProofAnswer) }},
	} {
		stream := newTestSmtpProofStream(t, nil, func(edge *testSmtpProofEdge) error {
			if _, err := edge.next(); err != nil {
				return err
			}
			if err := edge.answerPart(uint32(c.code), 0); err != nil {
				return err
			}
			return edge.conn.Close()
		})
		if err := stream.SubmitPart(context.Background(), part); !c.check(err) {
			t.Errorf("%s: %v", c.code, err)
		}
	}
}

// A pipe's end that says after each write how many octets have gone in all.
type testSmtpProofCountedConn struct {
	net.Conn
	byteCount int
	wrote     func(byteCount int)
}

func (self *testSmtpProofCountedConn) Write(p []byte) (int, error) {
	n, err := self.Conn.Write(p)
	self.byteCount += n
	self.wrote(self.byteCount)
	return n, err
}

// A part whose octets fill its last record: the edge answers it before the sender has looked for more of it, and that is
// the answer to the whole part.
func TestSmtpProofStreamTakesTheAnswerToAPartOfFullRecords(t *testing.T) {
	const recordCount = 2
	head, err := EncodeSmtpProofPartHead(testSmtpProofSendId, testSmtpProofPart((recordCount-1)*SmtpProofRecordPayloadMaxByteCount+1))
	if err != nil {
		t.Fatal(err)
	}
	part := testSmtpProofPart(recordCount*SmtpProofRecordPayloadMaxByteCount - len(head))
	sidecarEnd, edgeEnd := net.Pipe()
	conn := &testSmtpProofCountedConn{Conn: sidecarEnd}
	stream := NewSmtpProofStream(conn, testSmtpProofSendId, DefaultSmtpSenderSettings(), nil)
	isWhole := false
	conn.wrote = func(byteCount int) {
		if byteCount != recordCount*(SmtpProofRecordHeaderByteCount+SmtpProofRecordPayloadMaxByteCount) {
			return
		}
		isWhole = true
		for deadline := time.Now().Add(testScaled(10 * time.Second)); len(stream.answers) == 0 && time.Now().Before(deadline); {
			runtime.Gosched()
		}
	}
	served := make(chan error, 1)
	go func() {
		edge := &testSmtpProofEdge{conn: edgeEnd}
		if _, err := edge.part(); err != nil {
			served <- err
			return
		}
		served <- edge.answerPart(uint32(protocol.SmtpProofCode_SMTP_PROOF_OK), 0)
	}()
	if err := stream.SubmitPart(context.Background(), part); err != nil || !isWhole {
		t.Errorf("a part of %d full records, whole %t: %v", recordCount, isWhole, err)
	}
	stream.Close()
	edgeEnd.Close()
	if err := <-served; err != nil {
		t.Errorf("the edge: %v", err)
	}
}

// What breaks the protocol ends the stream, for the TLS client and for the call that waits.
func TestSmtpProofStreamEndsOutsideTheProtocol(t *testing.T) {
	small := DefaultSmtpSenderSettings()
	small.ProofStreamMaxByteCount = 1000
	handshakeAnswer, err := EncodeSmtpHandshakeResultRecord(&protocol.SmtpHandshakeResult{Code: 1})
	if err != nil {
		t.Fatal(err)
	}
	partAnswer, err := EncodeSmtpProofResultRecord(&protocol.SmtpProofResult{Code: 1})
	if err != nil {
		t.Fatal(err)
	}
	for name, octets := range map[string][]byte{
		"an answer of another call": handshakeAnswer,
		"a sidecar's own record":    {SmtpProofRecordPart, 0x55, 0x52, 0, 0},
		"a record too long":         {23, 3, 3, 0xff, 0xff},
		"more than Read takes":      testSmtpTlsRecord(1, 1000),
		"half a record":             testSmtpTlsRecord(1, 10)[:9],
		"nothing":                   {},
	} {
		stream := newTestSmtpProofStream(t, small, func(edge *testSmtpProofEdge) error {
			if _, err := edge.part(); err != nil {
				return err
			}
			// the sidecar may end its side inside a long write
			edge.conn.Write(octets)
			return edge.conn.Close()
		})
		if err := stream.SubmitPart(context.Background(), testSmtpProofPart(164)); err == nil || errors.Is(err, ErrSmtpProofRefused) {
			t.Errorf("%s: the part answered %v", name, err)
		}
		if _, err := io.ReadAll(stream); err == nil && name != "nothing" {
			t.Errorf("%s: the TLS client read on to a clean end", name)
		}
	}

	// two answers to one part: the second is owed to nothing
	stream := newTestSmtpProofStream(t, nil, func(edge *testSmtpProofEdge) error {
		if _, err := edge.part(); err != nil {
			return err
		}
		edge.conn.Write(partAnswer)
		edge.conn.Write(partAnswer)
		return nil
	})
	if err := stream.SubmitPart(context.Background(), testSmtpProofPart(164)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(stream); !errors.Is(err, errSmtpProofAnswer) {
		t.Errorf("a second answer: %v", err)
	}
}

// An edge that takes a part and says nothing holds its sender for ProofAnswerTimeout, or until its context ends.
func TestSmtpProofStreamWaitsNoLongerThanItsLimits(t *testing.T) {
	settings := DefaultSmtpSenderSettings()
	settings.ProofAnswerTimeout = time.Millisecond
	silent := func(edge *testSmtpProofEdge) error {
		_, err := edge.part()
		return err
	}
	if err := newTestSmtpProofStream(t, settings, silent).SubmitPart(context.Background(), testSmtpProofPart(164)); !errors.Is(err, errSmtpProofTimeout) {
		t.Errorf("a silent edge: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stream := newTestSmtpProofStream(t, nil, func(edge *testSmtpProofEdge) error {
		defer cancel()
		return silent(edge)
	})
	if err := stream.SubmitPart(ctx, testSmtpProofPart(164)); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled send: %v", err)
	}
}
