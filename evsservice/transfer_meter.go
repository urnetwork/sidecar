// evs's transfer metering (QUOTA-M2-10; §20.6's table, §11.13's transfer row; DESIGN-SECOND-PASS.md §48.11's
// "Transfer in and out", D-TIER-25, Q-TIER-23, entry 23's Appendix D item 50; tier-storage-charge): MeterTransfer
// wraps the router, so every /evs/* request counts the octets it brought and the octets it was answered with into
// UsageBatcher.AddTransfer, on meter evs, for the caller's network: the token's, never the repo's, which takes only
// stored-byte deltas. Reads, uploads and pushes count alike, a refused one's bytes and a phone's fallback download
// included, and a spent network's unpaid reads too, which api then finds no balance for (reading 5). An admitted
// re-seed upload, including its retries, is free (§11.13).
//
//   - The caller is known once the guard has verified the token, and it tells the meter then. A request with no
//     verified token names no network, so its bytes count for no one.
//   - What counts is what crossed evs after TLS ended, heads and bodies (§48.11): the request's head, its request
//     line, Host and every header line and the blank line that ends them; the body bytes the handler read; the
//     reply's head, its status line, every header line the handler set, the Date line net/http adds where the
//     handler set none, and the blank line; and the body bytes the handler wrote. A head is counted in HTTP/1.1's
//     form as the handler sees it, so a header net/http adds past the handler's map (a Content-Length it computes, a
//     sniffed Content-Type), a chunk's framing and HTTP/2's compressed heads are not counted as they cross, a
//     reading named in tier-storage-charge's report.
//   - The bodies are what the device sealed, compressed before sealing, so the count is the ciphertext as it crossed
//     and never a plaintext size, and evs learns no size it does not store (I-2).
//   - A retried request is a request again, and counts each time it crosses.
//   - Bytes go to the batcher as they move, every FlushByteCount of them and at the request's end, so a long
//     reply's bytes reach the open window while it streams and an unclean exit loses at most that window
//     (§20.6's loss row). Each byte is added once: this is the one place evs counts transfer (FI-13 (a)), and the
//     hourly storage charge (compute_storage) counts bytes at rest, never these.
//
// A recorder (MeterTransferRecorded, EvsEngineDeps.TransferRecorder) is told each request's counts by part at its end,
// counts and the caller's network alone: TIER-21's recorder of evs's transfer counts (INTEGRATION-SECOND-PASS.md §4).
//
// A meter given no batcher counts nothing and passes every request through unchanged. Safe for concurrent use.

package evsservice

import (
	"io"
	"net/http"
	"strconv"
	"sync"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

type TransferMeterSettings struct {
	// The bytes a request gathers before they go to the batcher: 64 KiB, small against a window and large
	// enough that a streamed frame costs the batcher's lock once. Non-positive sends every read and write's
	// count at once.
	FlushByteCount int64
}

func DefaultTransferMeterSettings() *TransferMeterSettings {
	return &TransferMeterSettings{
		FlushByteCount: 64 * 1024,
	}
}

// What one request moved across evs, as the meter counted it: its octets by part and whom they counted to. Counts and
// an id alone, never a path, a header or a body.
type TransferMeterRecord struct {
	// The token's network, the zero id where no token verified and the bytes counted for no one.
	NetworkId connect.Id
	// A re-seed upload's, whose bytes counted for no one (§11.13).
	Reseed                bool
	RequestHeadByteCount  int64
	RequestBodyByteCount  int64
	ResponseHeadByteCount int64
	ResponseBodyByteCount int64
}

// Every octet the record counts.
func (self *TransferMeterRecord) ByteCount() int64 {
	return self.RequestHeadByteCount + self.RequestBodyByteCount + self.ResponseHeadByteCount + self.ResponseBodyByteCount
}

// Told each request's counts once it ends: a test harness's recorder of evs's transfer counts. Called on the
// request's goroutine; must not block.
type TransferMeterRecorder interface {
	RecordTransfer(record *TransferMeterRecord)
}

// See the file header.
type transferMeter struct {
	handler  http.Handler
	usage    *UsageBatcher
	settings *TransferMeterSettings
	recorder TransferMeterRecorder
	log      sidecar.Logger
}

// handler with every request's and reply's octets counted into usage for the caller's network. settings may be nil
// for the defaults, log nil to discard, and usage nil to count nothing. See the file header.
func MeterTransfer(handler http.Handler, usage *UsageBatcher, settings *TransferMeterSettings, log sidecar.Logger) http.Handler {
	return MeterTransferRecorded(handler, usage, settings, nil, log)
}

// MeterTransfer, each request's counts told to recorder at its end; recorder may be nil.
func MeterTransferRecorded(handler http.Handler, usage *UsageBatcher, settings *TransferMeterSettings, recorder TransferMeterRecorder, log sidecar.Logger) http.Handler {
	if usage == nil {
		return handler
	}
	if settings == nil {
		settings = DefaultTransferMeterSettings()
	}
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	return &transferMeter{handler: handler, usage: usage, settings: settings, recorder: recorder, log: log}
}

func (self *transferMeter) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	meterWriter := &transferMeterWriter{ResponseWriter: writer, meter: self, proto: request.Proto}
	meterWriter.flusher, _ = writer.(http.Flusher)
	defer meterWriter.finish()
	meterWriter.add(transferPartRequestHead, transferRequestHeadByteCount(request), false)
	meteredRequest := request.WithContext(request.Context())
	if request.Body != nil {
		body := &transferMeterBody{ReadCloser: request.Body, writer: meterWriter}
		meteredRequest.Body = body
		sidecar.StorageBodyObserveTransfer(meteredRequest, &body.ReadCloser)
	}
	self.handler.ServeHTTP(meterWriter, meteredRequest)
}

// The four parts of a request's crossing.
type transferPart int

const (
	transferPartRequestHead transferPart = iota
	transferPartRequestBody
	transferPartResponseHead
	transferPartResponseBody
)

// The octets of a head's header lines in HTTP/1.1's form: "Name: value" and CRLF for every value.
func transferHeaderByteCount(header http.Header) int64 {
	count := int64(0)
	for name, values := range header {
		for _, value := range values {
			count += int64(len(name) + len(": ") + len(value) + len("\r\n"))
		}
	}
	return count
}

// The request's head as it crossed, in HTTP/1.1's form: its request line, its Host line, a Transfer-Encoding line
// where it had one, its header lines and the blank line that ends them.
func transferRequestHeadByteCount(request *http.Request) int64 {
	count := int64(len(request.Method) + len(" ") + len(request.RequestURI) + len(" ") + len(request.Proto) + len("\r\n"))
	if request.Host != "" {
		count += int64(len("Host: ") + len(request.Host) + len("\r\n"))
	}
	for _, encoding := range request.TransferEncoding {
		count += int64(len("Transfer-Encoding: ") + len(encoding) + len("\r\n"))
	}
	return count + transferHeaderByteCount(request.Header) + int64(len("\r\n"))
}

// A reply's head of status under proto, in HTTP/1.1's form: its status line, its header lines, the Date line net/http
// adds where the handler set none, and the blank line.
func transferResponseHeadByteCount(proto string, status int, header http.Header) int64 {
	if proto == "" {
		proto = "HTTP/1.1"
	}
	count := int64(len(proto) + len(" ") + len(strconv.Itoa(status)) + len(" ") + len(http.StatusText(status)) + len("\r\n"))
	count += transferHeaderByteCount(header)
	if _, ok := header["Date"]; !ok {
		count += int64(len("Date: ") + len(http.TimeFormat) + len("\r\n"))
	}
	return count + int64(len("\r\n"))
}

// One request's count, and its reply's writer. The body may be read off the request's goroutine, as a streamed
// upload's is, so the count is locked.
type transferMeterWriter struct {
	http.ResponseWriter
	meter   *transferMeter
	flusher http.Flusher
	// the request's protocol, which the reply's status line names
	proto string

	stateLock sync.Mutex
	// the token's network, zero until the guard has verified one
	callerNetworkId connect.Id
	reseedUpload    bool
	// counted and not yet handed to the batcher
	pendingByteCount int64
	// whether the final reply's head was counted
	headCounted bool
	// every part's octets so far, for the recorder
	partByteCounts [4]int64
}

// The guard's word that the request's token verified for networkId. Only the first counts: a request has one
// token.
func (self *transferMeterWriter) setCaller(networkId connect.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.callerNetworkId == (connect.Id{}) {
		self.callerNetworkId = networkId
	}
}

// Counts byteCount octets of part that moved, and hands the batcher what has gathered once it passes the flush
// count, or whatever there is at the request's end.
func (self *transferMeterWriter) add(part transferPart, byteCount int64, end bool) {
	var callerNetworkId connect.Id
	var flushByteCount int64
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.partByteCounts[part] += byteCount
		if self.reseedUpload {
			return
		}
		self.pendingByteCount += byteCount
		if self.callerNetworkId == (connect.Id{}) {
			return
		}
		if end || self.meter.settings.FlushByteCount <= self.pendingByteCount {
			callerNetworkId = self.callerNetworkId
			flushByteCount = self.pendingByteCount
			self.pendingByteCount = 0
		}
	}()
	if flushByteCount <= 0 {
		return
	}
	if err := self.meter.usage.AddTransfer(callerNetworkId, flushByteCount); err != nil {
		// a closed batcher, at shutdown: under-billing only, as an unclean exit's open window is
		self.meter.log.Infof("[evs] transfer of a request not counted: %v", err)
	}
}

// Counts the reply's head of status once it is sent: an informational head each time, the final one once.
func (self *transferMeterWriter) countHead(status int) {
	self.stateLock.Lock()
	if self.headCounted {
		self.stateLock.Unlock()
		return
	}
	if status < 100 || 200 <= status {
		self.headCounted = true
	}
	self.stateLock.Unlock()
	self.add(transferPartResponseHead, transferResponseHeadByteCount(self.proto, status, self.ResponseWriter.Header()), false)
}

func (self *transferMeterWriter) finish() {
	// a handler that wrote nothing is answered 200 with an empty body when it returns
	self.countHead(http.StatusOK)
	self.add(transferPartResponseBody, 0, true)
	if self.meter.recorder == nil {
		return
	}
	self.stateLock.Lock()
	record := &TransferMeterRecord{
		NetworkId:             self.callerNetworkId,
		Reseed:                self.reseedUpload,
		RequestHeadByteCount:  self.partByteCounts[transferPartRequestHead],
		RequestBodyByteCount:  self.partByteCounts[transferPartRequestBody],
		ResponseHeadByteCount: self.partByteCounts[transferPartResponseHead],
		ResponseBodyByteCount: self.partByteCounts[transferPartResponseBody],
	}
	self.stateLock.Unlock()
	self.meter.recorder.RecordTransfer(record)
}

func (self *transferMeterWriter) WriteHeader(status int) {
	self.countHead(status)
	self.ResponseWriter.WriteHeader(status)
}

func (self *transferMeterWriter) Write(body []byte) (int, error) {
	// a write before any head sends the 200's
	self.countHead(http.StatusOK)
	n, err := self.ResponseWriter.Write(body)
	if 0 < n {
		self.add(transferPartResponseBody, int64(n), false)
	}
	return n, err
}

// The read stream flushes each frame; a flush before any head sends the 200's.
func (self *transferMeterWriter) Flush() {
	if self.flusher != nil {
		self.countHead(http.StatusOK)
		self.flusher.Flush()
	}
}

// For http.ResponseController.
func (self *transferMeterWriter) Unwrap() http.ResponseWriter {
	return self.ResponseWriter
}

// The request's body, each byte read counted.
type transferMeterBody struct {
	io.ReadCloser
	writer *transferMeterWriter
}

func (self *transferMeterBody) Read(body []byte) (int, error) {
	n, err := self.ReadCloser.Read(body)
	if 0 < n {
		self.writer.add(transferPartRequestBody, int64(n), false)
	}
	return n, err
}

// Tells the meter serving writer, if one is, that its request's token verified for networkId. A paced writer
// stands in front of the meter's, so the chain is walked.
func meterTransferCaller(writer http.ResponseWriter, networkId connect.Id) {
	if meter := requestTransferMeter(writer); meter != nil {
		meter.setCaller(networkId)
	}
}

// Called after recovery admission and before the first body read, so even a streamed upload never flushes
// transfer to the caller's open usage window. Its stored bytes follow the ordinary storage accounting.
func excludeReseedTransfer(writer http.ResponseWriter) {
	if meter := requestTransferMeter(writer); meter != nil {
		meter.stateLock.Lock()
		defer meter.stateLock.Unlock()
		meter.reseedUpload = true
	}
}

func requestTransferMeter(writer http.ResponseWriter) *transferMeterWriter {
	for writer != nil {
		if meterWriter, ok := writer.(*transferMeterWriter); ok {
			return meterWriter
		}
		unwrapper, ok := writer.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		writer = unwrapper.Unwrap()
	}
	return nil
}
