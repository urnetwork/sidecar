// What a call on Chutes costs when its answer doesn't reach the device whole (owner decision 1283), and when Chutes
// refuses it: Chutes' adapter told usage: stream, inside the broker's real admission, relay and settlement
// (broker_tee_prepare_test.go's relay world), against the synthetic Chutes API of broker_chutes_test.go, whose answers
// carry the running counts and the sealed pieces of Chutes' published form. Every piece is zeros of the length wanted,
// since the broker sees nothing else of one.
package computeservice

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The relay world's authority for a call settled by its answer: it answers with the counts it was given, at the relay
// world's own prices.
type testTeeMade struct {
	*testTeeRelay
	api    *testChutesTeeApi
	counts []ComputeUsage
	// hears of each sealed piece once it is written to the device, with how many that makes; nil for nobody
	onPiece func(count int)
}

// See computeTeeServedAuthority.
func (self *testTeeMade) served(ctx context.Context, op computeTeeOperation, usage ComputeUsage) error {
	self.counts = append(self.counts, usage)
	return ctx.Err()
}

// See computeTeeAuthority: an error where no counts came, as a real authority answers.
func (self *testTeeMade) authenticate(ctx context.Context, op computeTeeOperation) (computeTeeRecord, error) {
	record, err := self.testTeeRelay.authenticate(ctx, op)
	if err != nil || len(self.counts) == 0 {
		return computeTeeRecord{}, errTestTeeUnavailable
	}
	record.usage = self.counts[len(self.counts)-1]
	record.billing.key.providerRequestId = record.usage.RequestId
	return record, nil
}

// A relay world whose Chutes tells usage in the stream, prepared, its invoke route answering answer.
func newTestTeeMade(t *testing.T, answer func(writer http.ResponseWriter)) *testTeeMade {
	t.Helper()
	w := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, w)
	settings := DefaultComputeChutesTeeSettings()
	settings.Usage = ComputeChutesUsageStream
	adapter, err := newComputeChutesTeeAdapter(&computeChutesTeeArgs{
		settings:  settings,
		route:     w.pinned,
		apiKey:    func(ctx context.Context) (string, error) { return testChutesTeeApiKey, nil },
		canInvoke: func(context.Context) bool { return true },
		transport: api.transport(),
		now:       w.operations.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	made := &testTeeMade{testTeeRelay: w, api: api}
	w.broker.adapter = &testChutesTeeRecorded{adapter: adapter, relay: w}
	w.broker.authority = made
	api.setAnswer(answer)
	if _, err := w.broker.prepare(context.Background(), w.terms.request); err != nil {
		t.Fatal(err)
	}
	return made
}

// One invoke as the route makes it, for a device whose request is device and an engine that ends its requests with end;
// what reached the device beside what invoke answered.
func (self *testTeeMade) invokeFor(t *testing.T, device context.Context, end context.Context) (string, *computeTeeCharge, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(device, self.broker.settings.InvokeTimeout)
	defer cancel()
	recorder := httptest.NewRecorder()
	pieceCount := 0
	written := func(p []byte) (int, error) {
		byteCount, err := recorder.Write(p)
		for range strings.Count(string(p), `"e2e"`) {
			pieceCount += 1
			if self.onPiece != nil {
				self.onPiece(pieceCount)
			}
		}
		return byteCount, err
	}
	guarded := newComputeInferRelayTestRequest(device, &computeInferTestDeadlineWriter{
		ResponseWriter: &computeInferRelayTestWriter{ResponseRecorder: recorder, onWrite: written}})
	guarded.Caller = self.caller
	guarded.engine.endCtx = end
	guarded.engine.deps = &ComputeEngineDeps{testPaymentStopped: func(context.Context) (bool, error) { return false, nil }}
	_, downstream := readComputeInferRequest(guarded)
	if downstream == nil {
		t.Fatal("could not read the sealed request")
	}
	admitted, refusal, err := self.broker.admitInvocation(ctx, self.terms.request, self.header, []byte{255, 0, 1}, guarded)
	if err != nil || refusal != nil {
		return "", nil, err
	}
	var charge *computeTeeCharge
	err = downstream.serve(func(stream *ComputeStream) error {
		var err error
		charge, err = self.broker.invoke(ctx, admitted, stream)
		return err
	})
	return recorder.Body.String(), charge, err
}

// Whether the call was charged once for exactly these counts, both holds gone and never more than the hold.
func (self *testTeeMade) checkCharged(t *testing.T, charge *computeTeeCharge, err error, input uint64, output uint64) {
	t.Helper()
	if err != nil || charge == nil {
		t.Fatalf("the call was not charged: %v", err)
	}
	// the relay world's prices: a nano-USD an input token and two an output token
	if want := int64(input + 2*output); charge.usage.InputTokens != input || charge.usage.OutputTokens != output || charge.chargeNanoUsd != want {
		t.Fatalf("charged %d nano-USD for %d in and %d out, want %d for %d and %d", charge.chargeNanoUsd,
			charge.usage.InputTokens, charge.usage.OutputTokens, want, input, output)
	}
	exposure, held := self.accountStore.exposure()
	if len(self.counts) != 1 || !self.operations.finished || self.operations.decision.release || held != 0 ||
		exposure.unreflectedUnits != 5 || self.operations.op.holdNanoUsd < charge.chargeNanoUsd {
		t.Fatalf("the call did not settle once within its hold: %d holds, %+v", held, exposure)
	}
}

// Whether the call cost nothing: both holds are back at once, and it is not told as a refusal and its request id stays
// spent, since the call may have run.
func (self *testTeeMade) checkUnserved(t *testing.T, charge *computeTeeCharge, err error) {
	t.Helper()
	exposure, held := self.accountStore.exposure()
	if charge != nil || !errors.Is(err, errComputeTeeUnserved) || errors.Is(err, errComputeTeeRefused) || len(self.counts) != 0 {
		t.Fatalf("charged %+v, %v", charge, err)
	}
	if !self.operations.finished || !self.operations.decision.release || self.operations.reopened || held != 0 ||
		exposure.heldUnits != 0 || exposure.unreflectedUnits != 0 || !self.accountStore.releasedRequestIds[self.operations.op.opKey] {
		t.Fatalf("%d holds stayed: %+v", held, exposure)
	}
}

// Chutes' stream start, a running count, and a piece whose own text is byteCount long.
const testChutesInitFrame = "data: {\"e2e_init\": \"AAAA\"}\n\n"

func testChutesCountFrame(input int, output int) string {
	return fmt.Sprintf("data: {\"usage\":{\"prompt_tokens\":%d,\"total_tokens\":%d,\"completion_tokens\":%d}}\n\n", input, input+output, output)
}

func testChutesPieceFrame(byteCount int) string {
	return "data: {\"e2e\": \"" + base64.StdEncoding.EncodeToString(make([]byte, 12+byteCount+16)) + "\"}\n\n"
}

// An answer's first counted pieces, from token first to token last, one count before each as an instance writes them.
func testChutesPieces(input int, first int, last int) string {
	text := &strings.Builder{}
	for output := first; output <= last; output += 1 {
		text.WriteString(testChutesCountFrame(input, output) + testChutesPieceFrame(250))
	}
	return text.String()
}

// Writes text to the API's caller at once.
func testChutesWrite(writer http.ResponseWriter, text string) {
	io.WriteString(writer, text)
	writer.(http.Flusher).Flush()
}

// A person who stops an answer pays for what was made of it, and no less than one who reads it to its end: the device
// leaves after the third piece, the broker reads on, and both calls settle at the whole answer's 40 tokens.
func TestComputeTeeStoppedAnswerCostsWhatWasMade(t *testing.T) {
	for _, stops := range []bool{false, true} {
		device, leave := context.WithCancel(t.Context())
		defer leave()
		made := newTestTeeMade(t, func(writer http.ResponseWriter) {
			testChutesWrite(writer, testChutesInitFrame+testChutesPieces(100, 1, 3))
			if stops {
				leave()
			}
			testChutesWrite(writer, testChutesPieces(100, 4, 40)+testChutesPieceFrame(14))
		})
		got, charge, err := made.invokeFor(t, device, nil)
		made.checkCharged(t, charge, err, 100, 40)
		if !stops && strings.Count(got, `"e2e"`) != 41 {
			t.Fatalf("a device that stayed got %d pieces", strings.Count(got, `"e2e"`))
		}
		received := made.api.requests()
		header := received[len(received)-1].header
		if header.Get("X-E2E-Path") != "/v1/chat/completions" || header.Get("X-E2EE-Usage-Passthrough") != "true" ||
			header.Get("X-E2E-Stream") != "true" {
			t.Fatalf("the call asked for no counts: %v", header)
		}
	}
}

// An answer that is still being made at the call's deadline, or when the engine ends its requests in a deployment, costs
// what was made until then, by its last count, whether the device is there or not.
func testComputeTeeCutAnswer(t *testing.T, byDeadline bool, leaves bool) {
	t.Parallel()
	device, leave := context.WithCancel(t.Context())
	defer leave()
	engine, end := context.WithCancel(t.Context())
	defer end()
	arrived, over := make(chan struct{}), make(chan struct{})
	defer close(over)
	made := newTestTeeMade(t, func(writer http.ResponseWriter) {
		testChutesWrite(writer, testChutesInitFrame+testChutesPieces(100, 1, 7))
		// the broker has read what is written
		select {
		case <-arrived:
		case <-over:
			return
		}
		if leaves {
			leave()
		}
		if !byDeadline {
			end()
		}
		<-over
	})
	made.onPiece = func(count int) {
		if count == 7 {
			close(arrived)
		}
	}
	if byDeadline {
		made.broker.settings.InvokeTimeout = 5 * time.Second
	}
	_, charge, err := made.invokeFor(t, device, engine)
	made.checkCharged(t, charge, err, 100, 7)
}

func TestComputeTeeAnswerCutByTheDeadlineCostsItsLastCount(t *testing.T) {
	testComputeTeeCutAnswer(t, true, false)
}

func TestComputeTeeAnswerCutByTheDeadlineAfterTheDeviceLeftCostsItsLastCount(t *testing.T) {
	testComputeTeeCutAnswer(t, true, true)
}

func TestComputeTeeAnswerCutByTheEngineCostsItsLastCount(t *testing.T) {
	testComputeTeeCutAnswer(t, false, false)
}

func TestComputeTeeAnswerCutByTheEngineAfterTheDeviceLeftCostsItsLastCount(t *testing.T) {
	testComputeTeeCutAnswer(t, false, true)
}

// The last count that reads settles a call, since Chutes bills by its last one too, whatever came before it.
func TestComputeTeeAnswerSettlesByItsLastCount(t *testing.T) {
	for _, test := range []struct {
		name          string
		answer        string
		input, output uint64
	}{
		{"two answers at once and their sum", testChutesInitFrame + testChutesPieces(100, 1, 6) + testChutesPieces(100, 1, 2) +
			testChutesCountFrame(100, 8) + testChutesPieceFrame(250), 100, 8},
		{"a line that doesn't add up", testChutesInitFrame + testChutesPieces(100, 1, 5) +
			"data: {\"usage\":{\"prompt_tokens\":100,\"total_tokens\":100,\"completion_tokens\":150}}\n\n" + testChutesPieceFrame(250), 100, 5},
	} {
		t.Log(test.name)
		made := newTestTeeMade(t, func(writer http.ResponseWriter) { testChutesWrite(writer, test.answer) })
		_, charge, err := made.invokeFor(t, t.Context(), nil)
		made.checkCharged(t, charge, err, test.input, test.output)
	}
}

// An answer Chutes breaks off after some of it came costs nothing, or what was made of it where the settings say so,
// and the device keeps what it got: one that ends inside a frame, and one whose connection fails.
func TestComputeTeeAnswerChutesBreaksOff(t *testing.T) {
	for name, end := range map[string]func(writer http.ResponseWriter){
		"inside a frame":    func(writer http.ResponseWriter) { testChutesWrite(writer, "data: {\"e2") },
		"by its connection": func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
	} {
		for _, charges := range []bool{false, true} {
			t.Logf("%s, charged %v", name, charges)
			arrived, over := make(chan struct{}), make(chan struct{})
			made := newTestTeeMade(t, func(writer http.ResponseWriter) {
				testChutesWrite(writer, testChutesInitFrame+testChutesPieces(100, 1, 9))
				// the device has what is written
				select {
				case <-arrived:
				case <-over:
				}
				end(writer)
			})
			made.onPiece = func(count int) {
				if count == 9 {
					close(arrived)
				}
			}
			made.broker.settings.ChargeBrokenOff = charges
			got, charge, err := made.invokeFor(t, t.Context(), nil)
			close(over)
			if pieces := strings.Count(got, `"e2e"`); pieces != 9 {
				t.Errorf("the device got %d pieces", pieces)
			}
			if charges {
				made.checkCharged(t, charge, err, 100, 9)
			} else {
				made.checkUnserved(t, charge, err)
			}
		}
	}
}

// Text that no count came before never reaches the device, and the call costs nothing: an answer that hides its count,
// as a changed app can ask for, gives nobody a free answer, whether it is one long piece or many.
func TestComputeTeeAnswerWithoutACountNeverGoesOn(t *testing.T) {
	for name, answer := range map[string]string{
		"one piece":             testChutesPieceFrame(40_000),
		"many":                  strings.Repeat(testChutesPieceFrame(250), 12) + testChutesPieceFrame(14),
		"after an end mark":     testChutesPieceFrame(14) + testChutesPieceFrame(250),
		"a count after it":      testChutesPieceFrame(250) + testChutesCountFrame(100, 8),
		"a count that is wrong": "data: {\"usage\":{\"prompt_tokens\":1,\"total_tokens\":1,\"completion_tokens\":1}}\n\n" + testChutesPieceFrame(250),
	} {
		t.Log(name)
		made := newTestTeeMade(t, func(writer http.ResponseWriter) { testChutesWrite(writer, testChutesInitFrame+answer) })
		got, charge, err := made.invokeFor(t, t.Context(), nil)
		made.checkUnserved(t, charge, err)
		if strings.Contains(got, testChutesPieceFrame(250)) || 500 < len(got) {
			t.Fatalf("%d bytes of an answer without a count went on", len(got))
		}
	}
}

// An answer past what the call was admitted for, which only a changed app can ask the instance for, ends at the limit:
// the device gets nothing past it, Chutes' call is closed, and the person pays the limit. So does one that says less
// than it holds, as several answers at once do while they run.
func TestComputeTeeAnswerEndsAtTheAdmittedLimits(t *testing.T) {
	for _, test := range []struct {
		name          string
		answer        string
		input, output uint64
		pieces        int
	}{
		{"counts past the output limit", testChutesPieces(100, 1, 5000), 100, 200, 200},
		{"a prompt past the window", testChutesPieces(1001, 1, 50), 1000, 1, 0},
		{"three answers at once", strings.Repeat(testChutesPieces(100, 7, 7), 5000), 100, 201, 232},
	} {
		t.Log(test.name)
		closed := make(chan bool, 1)
		made := newTestTeeMade(t, func(writer http.ResponseWriter) {
			testChutesWrite(writer, testChutesInitFrame+test.answer)
			// the answer goes on for as long as the broker holds the call open, and half a minute at most
			err := http.NewResponseController(writer).SetWriteDeadline(time.Now().Add(30 * time.Second))
			for err == nil {
				if _, err = io.WriteString(writer, testChutesPieceFrame(4000)); err == nil {
					writer.(http.Flusher).Flush()
				}
			}
			closed <- !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, http.ErrNotSupported)
		})
		got, charge, err := made.invokeFor(t, t.Context(), nil)
		made.checkCharged(t, charge, err, test.input, min(test.output, uint64(made.terms.maxOutput)))
		if pieces := strings.Count(got, `"e2e"`); pieces != test.pieces {
			t.Errorf("the device got %d pieces, want %d", pieces, test.pieces)
		}
		if !<-closed {
			t.Error("Chutes' call was left running")
		}
	}
}

// An answer nothing came of costs nothing.
func TestComputeTeeEmptyAnswerGivesTheHoldsBack(t *testing.T) {
	for _, answer := range []string{"", testChutesInitFrame, testChutesInitFrame + testChutesPieceFrame(14),
		testChutesInitFrame + "data: {\"e2e_error\": \"failed\"}\n\n", "{\"e2e\": \"AAAA\", \"usage\": {}}\n"} {
		made := newTestTeeMade(t, func(writer http.ResponseWriter) { testChutesWrite(writer, answer) })
		_, charge, err := made.invokeFor(t, t.Context(), nil)
		made.checkUnserved(t, charge, err)
	}
}

// A status that says Chutes refused the call counts as refused before it was sent: every 4xx, a 503 and a 529 leave
// neither the person's hold nor the account's, which is what a network's share counts, and the same request then runs on
// the next instance. The device is told a refusal of our own account there as a 502, which it moves to no other instance,
// since they all charge the one account. Any other failure may have come after the call ran, so both holds stay for its
// recovery.
func TestComputeTeeProviderRefusalGivesTheHoldsBack(t *testing.T) {
	for _, status := range []int{400, 401, 402, 403, 404, 409, 422, 429, 499, 503, 529} {
		made := newTestTeeMade(t, func(writer http.ResponseWriter) { writer.WriteHeader(status) })
		_, charge, err := made.invokeFor(t, t.Context(), nil)
		exposure, held := made.accountStore.exposure()
		var refusal *computeTeeRefusal
		if charge != nil || !errors.As(err, &refusal) || refusal.status != status || !errors.Is(err, errComputeTeeRefused) {
			t.Fatalf("%d: the refusal read %v", status, err)
		}
		if !made.operations.finished || !made.operations.decision.release || !made.operations.reopened || held != 0 || exposure.heldUnits != 0 {
			t.Fatalf("%d: %d holds stayed: %+v", status, held, exposure)
		}
		if told := refusal.deviceStatus(); (status == 401 || status == 402 || status == 403) && told != 502 ||
			(status == 429 || status == 503 || status == 529 || status == 404) && told != status {
			t.Fatalf("%d: the device is told %d", status, told)
		}

		made.api.setAnswer(func(writer http.ResponseWriter) {
			testChutesWrite(writer, testChutesInitFrame+testChutesPieces(100, 1, 2))
		})
		made.header.InstanceId = "other"
		_, charge, err = made.invokeFor(t, t.Context(), nil)
		made.checkCharged(t, charge, err, 100, 2)
	}
	for _, status := range []int{301, 500, 502, 504} {
		made := newTestTeeMade(t, func(writer http.ResponseWriter) { writer.WriteHeader(status) })
		_, charge, err := made.invokeFor(t, t.Context(), nil)
		exposure, held := made.accountStore.exposure()
		if charge != nil || !errors.Is(err, errComputeTeePending) || errors.Is(err, errComputeTeeRefused) ||
			made.operations.decision != nil || made.operations.reopened || held != 1 || exposure.heldUnits != 8 {
			t.Fatalf("%d: a call that may have run was taken for refused: %v", status, err)
		}
	}
}

// What was made of an answer: its last count, but the pieces that came where they are clearly more, and nothing for an
// end mark. A piece without a count before it stops the answer.
func TestComputeChutesMeterReadsWhatWasMade(t *testing.T) {
	settings := DefaultComputeChutesTeeSettings()
	for _, test := range []struct {
		name          string
		text          string
		input, output uint64
		counted       bool
		err           error
	}{
		{"nothing", testChutesInitFrame + testChutesPieceFrame(14), 0, 0, false, nil},
		{"pieces after the last count", testChutesCountFrame(700, 30) + testChutesPieceFrame(250) + testChutesPieceFrame(4000) + testChutesPieceFrame(14), 700, 30, true, nil},
		{"three answers at once, cut off", strings.Repeat(testChutesPieces(700, 1, 60), 3), 700, 180 - 32, true, nil},
		{"no count", testChutesInitFrame + testChutesPieceFrame(250), 0, 0, false, errComputeInferUncounted},
		{"a piece of another form", "data: {\"e2e\": {\"text\": \"" + strings.Repeat("a", 200) + "\"}}\n\n", 0, 0, false, errComputeInferUncounted},
		{"past the output limit", testChutesCountFrame(700, 1001), 700, 1001, true, errComputeInferPastLimits},
		{"past the window", testChutesCountFrame(1001, 1), 1001, 1, true, errComputeInferPastLimits},
	} {
		meter := &computeChutesMeter{settings: settings}
		var err error
		for frame := range strings.SplitAfterSeq(test.text, "\n\n") {
			if err == nil {
				err = meter.frame([]byte(frame), 1000, 1000)
			}
		}
		usage, counted := meter.made()
		if !errors.Is(err, test.err) || counted != test.counted || usage.InputTokens != test.input || usage.OutputTokens != test.output {
			t.Errorf("%s: %+v, %v, %v, want %d in and %d out", test.name, usage, counted, err, test.input, test.output)
		}
	}
}
