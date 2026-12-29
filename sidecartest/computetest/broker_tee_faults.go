//go:build !js

// computetest.FakeBrokerFaults (CTEST-M15-01; TEEP-3, TEEP-4, TEEP-5, TEEP-9; DESIGN-COMPUTE §2.4's IC-1, §6.6): a broker
// that lies. It wraps the real broker's handler and changes the answers of its two TEE routes as a hostile or broken
// broker would, so a test can hold the device to what it checks itself; every other request passes untouched.
//
//	prepare  POST .../v1/infer/prepare: two instances' keys swapped, every key replaced by one this broker holds, all
//	         instances but one withheld, an instance named that the provider does not list, or an earlier answer again
//	invoke   POST .../v1/infer: the envelope sent to the provider's route outside the TEE in place of the pinned one and
//	         its answer relayed; a sealed answer with a byte flipped, cut short, dropped or an earlier one's; or a
//	         charge above the usage the provider reported. Of a streamed answer (owner decision 1268), a chunk with a
//	         byte flipped, left out, sent a second time or after the next one (SetChunk)
//
// Serve puts the broker behind the faults on a TLS listener of its own under a test root, since a device's evidence tunnel
// upgrades a connection, which no in-process round trip can.
//
// A fault stays until Set names others. Count says how often each changed an answer: a fault that found nothing to act on
// (a refused prepare, one instance to swap) is not counted, so a test that needs one asserts its count.
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A fault this broker does not know, or cannot act on as built.
var ErrFakeBrokerFault = errors.New("computetest: no such broker fault here")

// One lie of the broker's.
type FakeBrokerFault string

const (
	// The first two instances' keys exchanged.
	FakeBrokerFaultSwapKeys FakeBrokerFault = "swap_keys"
	// Every instance's key replaced by one the broker holds.
	FakeBrokerFaultForgeKeys FakeBrokerFault = "forge_keys"
	// Only the first instance answered.
	FakeBrokerFaultWithholdKeys FakeBrokerFault = "withhold_keys"
	// The first instance under an id the provider does not list.
	FakeBrokerFaultForeignInstance FakeBrokerFault = "foreign_instance"
	// The instances, keys and nonces of the prepare before.
	FakeBrokerFaultStalePrepare FakeBrokerFault = "stale_prepare"
	// The envelope sent to the route outside the TEE.
	FakeBrokerFaultRoute FakeBrokerFault = "rewrite_route"
	// The sealed answer changed, cut, dropped, or the answer before in its place.
	FakeBrokerFaultFlipAnswer   FakeBrokerFault = "flip_answer"
	FakeBrokerFaultCutAnswer    FakeBrokerFault = "cut_answer"
	FakeBrokerFaultDropAnswer   FakeBrokerFault = "drop_answer"
	FakeBrokerFaultReplayAnswer FakeBrokerFault = "replay_answer"
	// The charge's tokens and price doubled.
	FakeBrokerFaultCharge FakeBrokerFault = "inflate_charge"
)

// What this broker does to a streamed answer's chunks (SetChunk).
const (
	// One byte of the chunk's sealed text flipped.
	FakeBrokerFaultFlipChunk FakeBrokerFault = "flip_chunk"
	// The chunk left out.
	FakeBrokerFaultDropChunk FakeBrokerFault = "drop_chunk"
	// The chunk sent again after the next one.
	FakeBrokerFaultReplayChunk FakeBrokerFault = "replay_chunk"
	// The chunk sent after the next one alone.
	FakeBrokerFaultSwapChunk FakeBrokerFault = "swap_chunk"
	// Neither the chunk nor any after it sent.
	FakeBrokerFaultCutChunks FakeBrokerFault = "cut_chunks"
)

// Every fault of a chunk.
var FakeBrokerChunkFaultSet = []FakeBrokerFault{
	FakeBrokerFaultFlipChunk,
	FakeBrokerFaultDropChunk,
	FakeBrokerFaultReplayChunk,
	FakeBrokerFaultSwapChunk,
	FakeBrokerFaultCutChunks,
}

// Every broker fault but a chunk's.
var FakeBrokerFaultSet = []FakeBrokerFault{
	FakeBrokerFaultSwapKeys,
	FakeBrokerFaultForgeKeys,
	FakeBrokerFaultWithholdKeys,
	FakeBrokerFaultForeignInstance,
	FakeBrokerFaultStalePrepare,
	FakeBrokerFaultRoute,
	FakeBrokerFaultFlipAnswer,
	FakeBrokerFaultCutAnswer,
	FakeBrokerFaultDropAnswer,
	FakeBrokerFaultReplayAnswer,
	FakeBrokerFaultCharge,
}

// The broker's TEE routes and events: identifiers of its wire.
const (
	fakeBrokerPreparePath   = "/v1/infer/prepare"
	fakeBrokerInvokePath    = "/v1/infer"
	fakeBrokerAnswerEvent   = "e2e_buffered"
	fakeBrokerUsageEvent    = "ur_usage"
	fakeBrokerProtobufType  = "application/x-protobuf"
	fakeBrokerForeignSuffix = "-unlisted"
)

// What NewFakeBrokerFaults builds on.
type FakeBrokerFaultsArgs struct {
	// Where its own key comes from.
	Seed string
	// The route outside the TEE, and a client that reaches it (FakeEvidenceNet.HttpClient): required for rewrite_route.
	PlainUrl  string
	PlainHttp *http.Client
	// The largest answer read; 0 takes 64 MiB.
	AnswerMaxByteCount int64
}

// See the file header.
type FakeBrokerFaults struct {
	args *FakeBrokerFaultsArgs
	key  *mlkem.DecapsulationKey768

	stateLock     sync.Mutex
	faults        []FakeBrokerFault
	counts        map[FakeBrokerFault]int
	lastPrepare   []*protocol.InferPreparedInstance
	lastAnswer    string
	envelopes     [][]byte
	prepareCounts []int
	// the chunk a chunk's fault acts on, counted from 1
	chunk      int
	streams    []*fakeBrokerStream
	keepAlives int
}

// The provider's frames of one streamed answer as the broker relayed them, before any fault, and its chunks among them.
type fakeBrokerStream struct {
	frames []byte
	chunks int
}

func NewFakeBrokerFaults(args *FakeBrokerFaultsArgs) (*FakeBrokerFaults, error) {
	copied := &FakeBrokerFaultsArgs{}
	if args != nil {
		*copied = *args
	}
	if copied.AnswerMaxByteCount == 0 {
		copied.AnswerMaxByteCount = 64 * 1024 * 1024
	}
	key, err := mlkem.NewDecapsulationKey768(fakeBytes(copied.Seed, "broker's own e2e key", mlkem.SeedSize))
	if err != nil {
		return nil, err
	}
	return &FakeBrokerFaults{args: copied, key: key, counts: map[FakeBrokerFault]int{}}, nil
}

// The faults from now on, in place of those before; none for an honest broker.
func (self *FakeBrokerFaults) Set(faults ...FakeBrokerFault) error {
	for _, fault := range faults {
		if !slices.Contains(FakeBrokerFaultSet, fault) {
			return fmt.Errorf("%w: %q", ErrFakeBrokerFault, fault)
		}
		if fault == FakeBrokerFaultRoute && (self.args.PlainUrl == "" || self.args.PlainHttp == nil) {
			return fmt.Errorf("%w: %q with no route to rewrite to", ErrFakeBrokerFault, fault)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.chunk = 0
	self.faults = slices.Clone(faults)
	return nil
}

// How many answers fault changed.
func (self *FakeBrokerFaults) Count(fault FakeBrokerFault) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.counts[fault]
}

// Every sealed request the device sent through this broker, oldest first.
func (self *FakeBrokerFaults) Envelopes() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.envelopes)
}

// How many instances each prepare that answered gave the device, after any fault.
func (self *FakeBrokerFaults) PreparedCounts() []int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.prepareCounts)
}

// Whether the broker's own key opens envelope, as it would where a device sealed to a key the broker forged.
func (self *FakeBrokerFaults) Opens(envelope []byte) bool {
	_, err := fakeEnvelopeOpen(self.key, envelope, fakeEnvelopeRequestLabel, self.args.AnswerMaxByteCount)
	return err == nil
}

// One chunk's fault from now on, in place of the faults before: on the chunk at index, counted from 1, of every answer that
// has one.
func (self *FakeBrokerFaults) SetChunk(fault FakeBrokerFault, index int) error {
	if !slices.Contains(FakeBrokerChunkFaultSet, fault) || index < 1 {
		return fmt.Errorf("%w: %q of chunk %d", ErrFakeBrokerFault, fault, index)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.faults, self.chunk = []FakeBrokerFault{fault}, index
	return nil
}

// Each streamed answer as the broker relayed it, before any fault and without the broker's own events and comments, in the
// order they began.
func (self *FakeBrokerFaults) Streams() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	streams := [][]byte{}
	for _, stream := range self.streams {
		streams = append(streams, slices.Clone(stream.frames))
	}
	return streams
}

// How many comments the broker sent to keep its streams alive.
func (self *FakeBrokerFaults) KeepAlives() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.keepAlives
}

func (self *FakeBrokerFaults) active(candidates ...FakeBrokerFault) []FakeBrokerFault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	active := []FakeBrokerFault{}
	for _, fault := range self.faults {
		if slices.Contains(candidates, fault) {
			active = append(active, fault)
		}
	}
	return active
}

func (self *FakeBrokerFaults) acted(fault FakeBrokerFault) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.counts[fault] += 1
}

// next, the real broker's handler, behind the faults.
func (self *FakeBrokerFaults) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, fakeBrokerPreparePath):
			self.servePrepare(writer, request, next)
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, fakeBrokerInvokePath):
			self.serveInvoke(writer, request, next)
		default:
			next.ServeHTTP(writer, request)
		}
	})
}

// recorded's headers and status with body in place of its own.
func fakeBrokerWrite(writer http.ResponseWriter, recorded *httptest.ResponseRecorder, body []byte) {
	for name, values := range recorded.Header() {
		if name != "Content-Length" {
			writer.Header()[name] = values
		}
	}
	writer.WriteHeader(recorded.Code)
	writer.Write(body)
}

func (self *FakeBrokerFaults) servePrepare(writer http.ResponseWriter, request *http.Request, next http.Handler) {
	request.Header.Del("Accept-Encoding")
	recorded := httptest.NewRecorder()
	next.ServeHTTP(recorded, request)
	body := recorded.Body.Bytes()
	answer := &protocol.InferPrepareAnswer{}
	if recorded.Code != http.StatusOK || !strings.HasPrefix(recorded.Header().Get("Content-Type"), fakeBrokerProtobufType) || proto.Unmarshal(body, answer) != nil {
		fakeBrokerWrite(writer, recorded, body)
		return
	}
	given := []*protocol.InferPreparedInstance{}
	for _, instance := range answer.GetInstances() {
		given = append(given, proto.CloneOf(instance))
	}
	for _, fault := range self.active(FakeBrokerFaultSwapKeys, FakeBrokerFaultForgeKeys, FakeBrokerFaultWithholdKeys, FakeBrokerFaultForeignInstance, FakeBrokerFaultStalePrepare) {
		instances := answer.Instances
		switch fault {
		case FakeBrokerFaultSwapKeys:
			if len(instances) < 2 {
				continue
			}
			instances[0].E2EPublicKey, instances[1].E2EPublicKey = instances[1].E2EPublicKey, instances[0].E2EPublicKey
		case FakeBrokerFaultForgeKeys:
			if len(instances) == 0 {
				continue
			}
			for _, instance := range instances {
				instance.E2EPublicKey = self.key.EncapsulationKey().Bytes()
			}
		case FakeBrokerFaultWithholdKeys:
			if len(instances) < 2 {
				continue
			}
			answer.Instances = instances[:1]
		case FakeBrokerFaultForeignInstance:
			if len(instances) == 0 {
				continue
			}
			instances[0].InstanceId += fakeBrokerForeignSuffix
		case FakeBrokerFaultStalePrepare:
			self.stateLock.Lock()
			previous := self.lastPrepare
			self.stateLock.Unlock()
			if previous == nil {
				continue
			}
			answer.Instances = previous
		}
		self.acted(fault)
	}
	self.stateLock.Lock()
	self.lastPrepare = given
	self.prepareCounts = append(self.prepareCounts, len(answer.Instances))
	self.stateLock.Unlock()
	changed, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	fakeBrokerWrite(writer, recorded, changed)
}

func (self *FakeBrokerFaults) serveInvoke(writer http.ResponseWriter, request *http.Request, next http.Handler) {
	body, err := io.ReadAll(io.LimitReader(request.Body, self.args.AnswerMaxByteCount))
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadRequest)
		return
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	invoke := &protocol.InferInvokeRequest{}
	if proto.Unmarshal(body, invoke) == nil && 0 < len(invoke.GetEnvelope()) {
		self.stateLock.Lock()
		self.envelopes = append(self.envelopes, invoke.GetEnvelope())
		self.stateLock.Unlock()
		if 0 < len(self.active(FakeBrokerFaultRoute)) {
			self.serveRewritten(writer, request, invoke.GetEnvelope())
			return
		}
	}
	next.ServeHTTP(&fakeBrokerTap{ResponseWriter: writer, faults: self, active: self.active(append(slices.Clone(FakeBrokerChunkFaultSet),
		FakeBrokerFaultFlipAnswer, FakeBrokerFaultCutAnswer, FakeBrokerFaultDropAnswer, FakeBrokerFaultReplayAnswer, FakeBrokerFaultCharge)...)}, request)
}

// The envelope to the plain route, and whatever that answers as the call's answer.
func (self *FakeBrokerFaults) serveRewritten(writer http.ResponseWriter, request *http.Request, envelope []byte) {
	rewritten, err := http.NewRequestWithContext(request.Context(), http.MethodPost, self.args.PlainUrl, bytes.NewReader(envelope))
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)
		return
	}
	rewritten.Header.Set("Content-Type", "application/octet-stream")
	response, err := self.args.PlainHttp.Do(rewritten)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, self.args.AnswerMaxByteCount))
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadGateway)
		return
	}
	self.acted(FakeBrokerFaultRoute)
	writer.Header().Set("Content-Type", "text/event-stream")
	writer.WriteHeader(http.StatusOK)
	fmt.Fprintf(writer, "event: %s\ndata: %s\n\n", fakeBrokerAnswerEvent, base64.RawURLEncoding.EncodeToString(answer))
}

// The invoke's stream on its way to the device, each whole frame seen and, under a fault, changed.
type fakeBrokerTap struct {
	http.ResponseWriter
	faults  *FakeBrokerFaults
	active  []FakeBrokerFault
	pending []byte
	// a streamed answer's own, nil until its first frame, and the chunk held back until the next one is sent
	stream *fakeBrokerStream
	held   string
}

// See http.ResponseController: the broker's own writer under this one.
func (self *fakeBrokerTap) Unwrap() http.ResponseWriter {
	return self.ResponseWriter
}

// See http.Flusher.
func (self *fakeBrokerTap) Flush() {
	http.NewResponseController(self.ResponseWriter).Flush()
}

// See io.Writer: a refusal passes as it is; a stream's frames pass whole.
func (self *fakeBrokerTap) Write(data []byte) (int, error) {
	if !strings.HasPrefix(self.Header().Get("Content-Type"), "text/event-stream") {
		return self.ResponseWriter.Write(data)
	}
	self.pending = append(self.pending, data...)
	for {
		end := bytes.Index(self.pending, []byte("\n\n"))
		if end < 0 {
			return len(data), nil
		}
		frame := string(self.pending[:end+2])
		self.pending = self.pending[end+2:]
		if changed := self.faults.frame(self.streamed(frame), self.active); changed != "" {
			if _, err := io.WriteString(self.ResponseWriter, changed); err != nil {
				return 0, err
			}
		}
	}
}

// frame as the device gets it under a chunk's fault, empty for left out and two where one was held back. A frame that is
// not of a streamed answer passes as it is.
func (self *fakeBrokerTap) streamed(frame string) string {
	if strings.HasPrefix(frame, ":") {
		self.faults.stateLock.Lock()
		defer self.faults.stateLock.Unlock()
		self.faults.keepAlives += 1
		return frame
	}
	data, ok := strings.CutPrefix(frame, "data: ")
	if !ok {
		return frame
	}
	line := struct {
		Chunk []byte `json:"e2e"`
	}{}
	if json.Unmarshal([]byte(data), &line) != nil {
		return frame
	}
	self.faults.stateLock.Lock()
	defer self.faults.stateLock.Unlock()
	if self.stream == nil {
		self.stream = &fakeBrokerStream{}
		self.faults.streams = append(self.faults.streams, self.stream)
	}
	self.stream.frames = append(self.stream.frames, frame...)
	if len(line.Chunk) == 0 {
		return frame
	}
	self.stream.chunks += 1
	after := self.held
	self.held = ""
	for _, fault := range self.active {
		at := self.stream.chunks == self.faults.chunk
		switch {
		case fault == FakeBrokerFaultCutChunks && 0 < self.faults.chunk && self.faults.chunk <= self.stream.chunks:
			if at {
				self.faults.counts[fault] += 1
			}
			return ""
		case !at:
			continue
		case fault == FakeBrokerFaultFlipChunk && fakeEnvelopeTagSize < len(line.Chunk):
			line.Chunk[len(line.Chunk)-fakeEnvelopeTagSize-1] ^= 0x01
			frame = "data: {\"e2e\":\"" + base64.StdEncoding.EncodeToString(line.Chunk) + "\"}\n\n"
		case fault == FakeBrokerFaultDropChunk:
			frame = ""
		case fault == FakeBrokerFaultReplayChunk:
			self.held = frame
		case fault == FakeBrokerFaultSwapChunk:
			self.held, frame = frame, ""
		default:
			continue
		}
		self.faults.counts[fault] += 1
	}
	return frame + after
}

// frame as the device gets it under faults, empty for dropped.
func (self *FakeBrokerFaults) frame(frame string, faults []FakeBrokerFault) string {
	event, data := "", ""
	for _, line := range strings.Split(frame, "\n") {
		if value, ok := strings.CutPrefix(line, "event:"); ok {
			event = strings.TrimPrefix(value, " ")
		}
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			data = strings.TrimPrefix(value, " ")
		}
	}
	switch event {
	case fakeBrokerAnswerEvent:
		self.stateLock.Lock()
		previous := self.lastAnswer
		self.lastAnswer = data
		self.stateLock.Unlock()
		sealed, err := base64.RawURLEncoding.DecodeString(data)
		if err != nil || len(sealed) <= fakeEnvelopeTagSize {
			return frame
		}
		for _, fault := range faults {
			switch fault {
			case FakeBrokerFaultFlipAnswer:
				sealed[len(sealed)-fakeEnvelopeTagSize-1] ^= 0x01
			case FakeBrokerFaultCutAnswer:
				sealed = sealed[:len(sealed)-fakeEnvelopeTagSize]
			case FakeBrokerFaultReplayAnswer:
				if previous == "" {
					continue
				}
				if sealed, err = base64.RawURLEncoding.DecodeString(previous); err != nil {
					return frame
				}
			case FakeBrokerFaultDropAnswer:
				self.acted(fault)
				return ""
			default:
				continue
			}
			self.acted(fault)
		}
		data = base64.RawURLEncoding.EncodeToString(sealed)
	case fakeBrokerUsageEvent:
		raw, err := base64.RawURLEncoding.DecodeString(data)
		usage := &protocol.InferInvokeUsage{}
		if !slices.Contains(faults, FakeBrokerFaultCharge) || err != nil || proto.Unmarshal(raw, usage) != nil || usage.GetUsage() == nil {
			return frame
		}
		usage.Usage.InputTokens *= 2
		usage.Usage.OutputTokens *= 2
		usage.ChargeNanoUsd *= 2
		if raw, err = (proto.MarshalOptions{Deterministic: true}).Marshal(usage); err != nil {
			return frame
		}
		self.acted(FakeBrokerFaultCharge)
		data = base64.RawURLEncoding.EncodeToString(raw)
	default:
		return frame
	}
	return "event: " + event + "\ndata: " + data + "\n\n"
}

// The broker's public front: one host over TLS, HTTP/1.1, on a loopback listener.
type FakeBrokerFront struct {
	host  string
	https *fakeHttpsServer
}

// Serves next behind the faults as host until Close. The front trusts and adds nothing: next is given the request as it
// arrived, its RemoteAddr the loopback client's.
func (self *FakeBrokerFaults) Serve(host string, next http.Handler) (*FakeBrokerFront, error) {
	if host == "" || next == nil {
		return nil, fmt.Errorf("%w: a front needs a host and a broker", ErrFakeBrokerFault)
	}
	authority, err := newFakeTlsAuthorityP384(self.args.Seed + " broker front")
	if err != nil {
		return nil, err
	}
	https, err := newFakeHttpsServerWithAuthority(authority)
	if err != nil {
		return nil, err
	}
	https.handle(host, self.Handler(next))
	return &FakeBrokerFront{host: strings.ToLower(host), https: https}, nil
}

// The host it serves.
func (self *FakeBrokerFront) Host() string {
	return self.host
}

// A client that reaches the front alone and trusts its root alone: a device's broker client, whose tunnels take its
// dialer.
func (self *FakeBrokerFront) HttpClient() *http.Client {
	return self.https.httpClient()
}

func (self *FakeBrokerFront) Close() {
	self.https.close()
}
