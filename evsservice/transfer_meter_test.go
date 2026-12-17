// QUOTA-M2-10's transfer tests on T2's fakes, with entry 23's heads (DESIGN-SECOND-PASS.md §48.11; tier-storage-charge):
// every request's and reply's octets, heads and bodies, counted once on meter evs to the caller's network, the token's
// and never the repo's, on a read, an upload and a push, each retry again; a request with no verified token counted for
// no one; bytes reaching the batcher while a reply still streams; and the heads counted as the octets that cross a
// real HTTP/1.1 connection.

package evsservice

import (
	"bufio"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Every request's transfer counts as the meter told them, in the order the requests ended.
type testTransferRecords struct {
	stateLock sync.Mutex
	records   []*TransferMeterRecord
}

func (self *testTransferRecords) RecordTransfer(record *TransferMeterRecord) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *record
	self.records = append(self.records, &copied)
}

// The last request's counts.
func (self *testTransferRecords) last(t *testing.T) *TransferMeterRecord {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.records) == 0 {
		t.Fatal("no request was recorded")
	}
	return self.records[len(self.records)-1]
}

// One request's counts: its bodies as given, both heads counted, and the caller's network.
func requireTransferRecord(t *testing.T, record *TransferMeterRecord, networkId connect.Id, requestBodyByteCount int64, responseBodyByteCount int64) {
	t.Helper()
	if record.NetworkId != networkId || record.RequestBodyByteCount != requestBodyByteCount || record.ResponseBodyByteCount != responseBodyByteCount ||
		record.RequestHeadByteCount <= 0 || record.ResponseHeadByteCount <= 0 {
		t.Fatalf("recorded %+v, want network %s, bodies %d and %d, and both heads", record, networkId, requestBodyByteCount, responseBodyByteCount)
	}
}

// The bytes api has applied on meter evs for the network, the open window sent first.
func drainedTransfer(t *testing.T, usage *UsageBatcher, quota *sidecartest.FakeQuota, networkId connect.Id) int64 {
	t.Helper()
	if err := usage.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	return quota.TransferUsed(networkId, sidecar.QuotaMeterEvs)
}

// An upload's body and its receipt count as the caller's transfer, and its stored bytes as the repo's network's:
// neither network takes the other's.
func TestMeterTransferCountsAnUploadToTheCallerNeverTheRepo(t *testing.T) {
	fixture := newUploadFixture(t)
	repoNetworkId := connect.Id(testId("network-b"))
	fixture.auth.setRepo(fixture.repoId, &EvsRepoFacts{Kind: protocol.RepoKind_REPO_KIND_GENERAL, NetworkId: sidecar.Id(repoNetworkId)})
	prior := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId)
	segment := testSegment(fixture.repoId, 300*1024, 0x41)
	recorder := fixture.upload(fixture.writer, "rw", segment, sha256.Sum256(segment), false)
	fixture.receipt(recorder)
	record := fixture.transfers.last(t)
	requireTransferRecord(t, record, fixture.networkId, int64(len(segment)), int64(recorder.Body.Len()))
	want := record.ByteCount()
	if got := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId) - prior; got != want {
		t.Fatalf("the caller's transfer %d, want the segment's and the receipt's, with their heads, %d", got, want)
	}
	if got := fixture.host.Quota.TransferUsed(repoNetworkId, sidecar.QuotaMeterEvs); got != 0 {
		t.Fatalf("the repo's network took %d of the caller's transfer", got)
	}
	if got := fixture.host.Quota.StoredDelta(repoNetworkId); got != int64(len(segment)) {
		t.Fatalf("the repo's network stored %d, want the segment's %d", got, len(segment))
	}
	if got := fixture.host.Quota.StoredDelta(fixture.networkId); got != 0 {
		t.Fatalf("the caller's network stored %d of the repo's bytes", got)
	}
	for _, batch := range fixture.host.Quota.Batches() {
		if batch.Producer != sidecar.QuotaProducerEvs {
			t.Fatalf("producer %q", batch.Producer)
		}
	}
}

func TestMeterTransferExcludesReseedSegmentRetries(t *testing.T) {
	fixture := newUploadFixture(t)
	fixture.setReseed(true)
	prior := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId)
	segment := testSegment(fixture.repoId, 300*1024, 0x43)
	segmentId := sha256.Sum256(segment)
	for range 2 {
		fixture.receipt(fixture.upload(fixture.admin, "admin", segment, segmentId, false))
		if got := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId); got != prior {
			t.Fatalf("re-seed upload billed %d transfer bytes", got-prior)
		}
		if got := fixture.host.Quota.StoredDelta(fixture.networkId); got != int64(len(segment)) {
			t.Fatalf("stored %d bytes, want %d", got, len(segment))
		}
	}
	for i, upload := range []struct {
		owner   sidecar.Id
		role    string
		closure bool
		reseed  bool
	}{{fixture.writer, "rw", false, true}, {fixture.admin, "admin", true, true}, {fixture.admin, "admin", false, false}} {
		fixture.setReseed(upload.reseed)
		ordinary := testSegment(fixture.repoId, 4*1024, byte(i+1))
		reply := fixture.upload(upload.owner, upload.role, ordinary, sha256.Sum256(ordinary), upload.closure)
		fixture.receipt(reply)
		record := fixture.transfers.last(t)
		requireTransferRecord(t, record, fixture.networkId, int64(len(ordinary)), int64(reply.Body.Len()))
		prior += record.ByteCount()
		if got := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId); got != prior {
			t.Fatalf("ordinary transfer %d, want %d for %+v", got, prior, upload)
		}
	}
}

func TestMeterTransferExcludesReseedHistoryRetries(t *testing.T) {
	fixture := newReseedFixture(t)
	usage := fixture.engine.deps.Uploads.Usage
	networkId := connect.Id(fixture.check.networkId)
	prior := drainedTransfer(t, usage, fixture.host.Quota, networkId)
	plan := fixture.kept()
	fixture.create(plan, "recovered")
	body := fixture.reseedBody(plan)
	for range 2 {
		fixture.requireCommitted(fixture.reseed(body), 1)
		fixture.awaitStepEights()
		if got := drainedTransfer(t, usage, fixture.host.Quota, networkId); got != prior {
			t.Fatalf("re-seed history billed %d transfer bytes", got-prior)
		}
	}
}

// A read's request and its framed reply count as the caller's transfer, each byte once.
func TestMeterTransferCountsARead(t *testing.T) {
	fixture := newUploadFixture(t)
	segment := testSegment(fixture.repoId, 700*1024, 0x42)
	segmentId := sha256.Sum256(segment)
	fixture.receipt(fixture.upload(fixture.writer, "rw", segment, segmentId, false))
	prior := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId)
	body := &protocol.EvsReadRequest{
		RefId:  testId("metered ref").Bytes(),
		Ranges: []*protocol.EvsReadRange{{SegmentId: segmentId[:], Offset: 0, Length: uint32(len(segment))}},
	}
	bodyBytes, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	recorder := fixture.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(fixture.repoId)+"/read", fixture.token(fixture.reader, repoScope(fixture.repoId, "r")), bodyBytes)
	if recorder.Code != http.StatusOK || recorder.Body.Len() < len(segment) {
		t.Fatalf("read: %d, %d bytes", recorder.Code, recorder.Body.Len())
	}
	record := fixture.transfers.last(t)
	requireTransferRecord(t, record, fixture.networkId, int64(len(bodyBytes)), int64(recorder.Body.Len()))
	want := record.ByteCount()
	if got := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId) - prior; got != want {
		t.Fatalf("transfer %d, want the request's and the reply's, with their heads, %d", got, want)
	}
	// a second drain finds nothing more: no byte counts twice
	if got := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId) - prior; got != want {
		t.Fatalf("transfer %d after a second drain, want %d", got, want)
	}
}

// A push's body and its reply count as the caller's transfer once, and step 8 adds none of its own; a refused
// push's bytes moved too, and count.
func TestMeterTransferCountsAPush(t *testing.T) {
	fixture := newPushFixture(t, nil)
	usage := fixture.engine.deps.Uploads.Usage
	networkId := connect.Id(fixture.check.networkId)
	prior := drainedTransfer(t, usage, fixture.host.Quota, networkId)
	plan := fixture.plan()
	fixture.create(plan, "metered")
	body := fixture.body(plan)
	bodyBytes, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	recorder := fixture.post(fixture.token(fixture.check.signerId), body)
	fixture.requireCommitted(recorder, 1)
	fixture.awaitStepEights()
	record := fixture.transfers.last(t)
	requireTransferRecord(t, record, networkId, int64(len(bodyBytes)), int64(recorder.Body.Len()))
	want := record.ByteCount()
	if got := drainedTransfer(t, usage, fixture.host.Quota, networkId) - prior; got != want {
		t.Fatalf("transfer %d, want the push's and its reply's, with their heads, %d", got, want)
	}
	// the same statement again, a retry, answers its commit, and its bytes moved again and count again
	again := fixture.post(fixture.token(fixture.check.signerId), body)
	fixture.requireCommitted(again, 1)
	fixture.awaitStepEights()
	record = fixture.transfers.last(t)
	requireTransferRecord(t, record, networkId, int64(len(bodyBytes)), int64(again.Body.Len()))
	want += record.ByteCount()
	// a deposit-only token is refused the read route: the refusal's bytes are its network's
	fixture.auth.grant(fixture.check.otherId, fixture.check.repoId, sidecar.AclEvsDeposit)
	refused := fixture.call(fixture.token(fixture.check.otherId, "deposit"), http.MethodGet, "/refs", nil)
	requireRefusal(t, refused, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	record = fixture.transfers.last(t)
	requireTransferRecord(t, record, networkId, 0, int64(refused.Body.Len()))
	want += record.ByteCount()
	if got := drainedTransfer(t, usage, fixture.host.Quota, networkId) - prior; got != want {
		t.Fatalf("transfer %d, want %d", got, want)
	}
}

// A request with no token, or one that does not verify, names no network: its bytes count for no one.
func TestMeterTransferCountsNothingWithoutAVerifiedToken(t *testing.T) {
	fixture := newUploadFixture(t)
	prior := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId)
	sent := len(fixture.host.Quota.SentBatches())
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(fixture.repoId)
	for _, token := range []string{"", "not a token"} {
		if recorder := fixture.serve(http.MethodGet, path, token, []byte("a body no one reads")); recorder.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d", token, recorder.Code)
		}
		if record := fixture.transfers.last(t); record.NetworkId != (connect.Id{}) || record.ResponseHeadByteCount <= 0 {
			t.Fatalf("token %q recorded %+v", token, record)
		}
	}
	if got := drainedTransfer(t, fixture.usage, fixture.host.Quota, fixture.networkId) - prior; got != 0 {
		t.Fatalf("transfer %d for requests with no verified token", got)
	}
	if got := len(fixture.host.Quota.SentBatches()) - sent; got != 0 {
		t.Fatalf("%d batches sent for requests with no verified token", got)
	}
}

// Bytes reach the batcher as they move, past the flush count and at the request's end, so a reply still
// streaming has already counted what it sent; the body read counts with the reply written.
func TestMeterTransferCountsWhileAReplyStreams(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	quota := sidecartest.NewFakeQuota(clock, nil, nil)
	host := &sidecar.ServiceHost{Quota: quota, Metrics: sidecartest.NewFakeMetrics(nil), Clock: clock}
	usage, err := NewUsageBatcher(t.Context(), host, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(usage.Close)
	networkId := connect.NewId()
	quota.SetBalance(networkId, 1024*1024*1024)
	var streamingTransfer int64
	var beforeCallerTransfer int64
	handler := MeterTransfer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, err := io.ReadAll(request.Body); err != nil {
			t.Error(err)
		}
		writer.Write(make([]byte, 100*1024))
		// no caller yet: nothing has been counted for anyone
		beforeCallerTransfer = drainedTransfer(t, usage, quota, networkId)
		meterTransferCaller(writer, networkId)
		// another network named later changes nothing: a request has one token
		meterTransferCaller(writer, connect.NewId())
		writer.Write(make([]byte, 100*1024))
		streamingTransfer = drainedTransfer(t, usage, quota, networkId)
		writer.Write(make([]byte, 10))
		if _, ok := writer.(http.Flusher); !ok {
			t.Error("the metered writer does not flush")
		}
	}), usage, &TransferMeterSettings{FlushByteCount: 64 * 1024}, nil)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/evs/v1/x", strings.NewReader("ten bytes!"))
	// the heads: the request's line, Host and blank line; the reply's 200 line, net/http's Date line and blank line
	heads := transferRequestHeadByteCount(request) + transferResponseHeadByteCount(request.Proto, http.StatusOK, http.Header{})
	if want := int64(len("POST /evs/v1/x HTTP/1.1\r\nHost: example.com\r\n\r\n") + len("HTTP/1.1 200 OK\r\nDate: Mon, 02 Jan 2006 15:04:05 GMT\r\n\r\n")); heads != want {
		t.Fatalf("heads of %d octets, want %d", heads, want)
	}
	handler.ServeHTTP(recorder, request)
	if beforeCallerTransfer != 0 {
		t.Fatalf("transfer %d before the token verified", beforeCallerTransfer)
	}
	if want := heads + int64(10+200*1024); streamingTransfer != want {
		t.Fatalf("transfer %d while streaming, want %d", streamingTransfer, want)
	}
	if got, want := drainedTransfer(t, usage, quota, networkId), heads+int64(10+200*1024+10); got != want {
		t.Fatalf("transfer %d at the end, want %d", got, want)
	}
	if recorder.Body.Len() != 200*1024+10 {
		t.Fatalf("the reply holds %d bytes", recorder.Body.Len())
	}
	if len(quota.Batches()) == 0 {
		t.Fatal("no batch applied")
	}
	for _, batch := range quota.Batches() {
		for _, event := range batch.Events {
			if event.NetworkId != networkId || event.Meter != sidecar.QuotaMeterEvs || event.StoredByteDelta != 0 {
				t.Fatalf("event %+v", event)
			}
		}
	}
}

// With no batcher there is nothing to count into, and the handler is served as it is.
func TestMeterTransferWithoutABatcherPassesThrough(t *testing.T) {
	served := 0
	handler := MeterTransfer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		served += 1
		if _, ok := writer.(*transferMeterWriter); ok {
			t.Error("metered with no batcher")
		}
		// no meter serves this writer, so naming a caller is a no-op
		meterTransferCaller(writer, connect.NewId())
	}), nil, nil, nil)
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/evs/v1/x", nil))
	if served != 1 {
		t.Fatalf("served %d times", served)
	}
}

// The heads count the octets that cross a real HTTP/1.1 connection, request line and header lines and the reply's status
// line, its header lines and net/http's Date line, besides the bodies, all to the token's network; a retried upload
// crosses, and counts, twice.
func TestMeterTransferCountsTheHeadsAsTheyCross(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	quota := sidecartest.NewFakeQuota(clock, nil, nil)
	host := &sidecar.ServiceHost{Quota: quota, Metrics: sidecartest.NewFakeMetrics(nil), Clock: clock}
	usage, err := NewUsageBatcher(t.Context(), host, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(usage.Close)
	networkId := connect.NewId()
	quota.SetBalance(networkId, 1024*1024*1024)
	reply := []byte("a sealed receipt")
	records := testTransferChannel(make(chan *TransferMeterRecord, 2))
	server := httptest.NewServer(MeterTransferRecorded(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		meterTransferCaller(writer, networkId)
		if _, err := io.ReadAll(request.Body); err != nil {
			t.Error(err)
		}
		// a reply whose every header the handler sets, so net/http adds only its Date line
		writer.Header().Set("Content-Type", "application/x-protobuf")
		writer.Header().Set("Content-Length", strconv.Itoa(len(reply)))
		writer.WriteHeader(http.StatusCreated)
		writer.Write(reply)
	}), usage, nil, records, nil))
	t.Cleanup(server.Close)
	connection, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	body := "ciphertext as the device sealed it"
	requestHead := "PUT /evs/v1/repos/r/segments/s?push=p HTTP/1.1\r\n" +
		"Host: " + server.Listener.Addr().String() + "\r\n" +
		"Authorization: Bearer a-token\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"\r\n"
	reader := bufio.NewReader(connection)
	total := int64(0)
	for attempt := range 2 {
		if _, err := io.WriteString(connection, requestHead+body); err != nil {
			t.Fatal(err)
		}
		// the reply's head as it crossed, to its blank line, then its body
		responseHeadByteCount := 0
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			responseHeadByteCount += len(line)
			if line == "\r\n" {
				break
			}
		}
		if _, err := io.ReadFull(reader, make([]byte, len(reply))); err != nil {
			t.Fatal(err)
		}
		// the meter tells the recorder once the handler returns, which may follow the reply's last byte
		record := <-records
		want := TransferMeterRecord{
			NetworkId:             networkId,
			RequestHeadByteCount:  int64(len(requestHead)),
			RequestBodyByteCount:  int64(len(body)),
			ResponseHeadByteCount: int64(responseHeadByteCount),
			ResponseBodyByteCount: int64(len(reply)),
		}
		if *record != want {
			t.Fatalf("attempt %d recorded %+v, want what crossed, %+v", attempt, record, want)
		}
		total += want.ByteCount()
	}
	if got := drainedTransfer(t, usage, quota, networkId); got != total {
		t.Fatalf("transfer %d, want both attempts' %d", got, total)
	}
}

// Each request's counts, sent as the meter tells them.
type testTransferChannel chan *TransferMeterRecord

func (self testTransferChannel) RecordTransfer(record *TransferMeterRecord) {
	copied := *record
	self <- &copied
}
