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
	guarded := newComputeInferRelayTestRequest(device, &computeInferTestDeadlineWriter{
		ResponseWriter: &computeInferRelayTestWriter{ResponseRecorder: recorder}})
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
func TestComputeTeeCutAnswerCostsItsLastCount(t *testing.T) {
	for _, ends := range []string{"deadline", "deadline after the device left", "engine", "engine after the device left"} {
		t.Run(ends, func(t *testing.T) {
			t.Parallel()
			device, leave := context.WithCancel(t.Context())
			defer leave()
			engine, end := context.WithCancel(t.Context())
			defer end()
			over := make(chan struct{})
			defer close(over)
			made := newTestTeeMade(t, func(writer http.ResponseWriter) {
				testChutesWrite(writer, testChutesInitFrame+testChutesPieces(100, 1, 7))
				// long enough for the broker to have read what is written
				time.Sleep(time.Second)
				if strings.HasSuffix(ends, "left") {
					leave()
				}
				if strings.HasPrefix(ends, "engine") {
					end()
				}
				<-over
			})
			if strings.HasPrefix(ends, "deadline") {
				made.broker.settings.InvokeTimeout = 5 * time.Second
			}
			_, charge, err := made.invokeFor(t, device, engine)
			made.checkCharged(t, charge, err, 100, 7)
		})
	}
}

// Without a usable count the call is settled by the bytes that passed: never free, and never at the whole hold. The
// synthetic request is three bytes, so its input is one token.
func TestComputeTeeAnswerWithoutACountCostsItsBytes(t *testing.T) {
	for _, test := range []struct {
		name          string
		answer        string
		input, output uint64
	}{
		{"no count at all", testChutesInitFrame + strings.Repeat(testChutesPieceFrame(250), 12) + testChutesPieceFrame(14), 1, 12},
		{"a count that falls", testChutesInitFrame + testChutesPieces(100, 5, 6) + testChutesCountFrame(100, 2) +
			testChutesPieceFrame(250) + testChutesPieceFrame(251), 100, 8},
		{"a count that doesn't add up", testChutesInitFrame + testChutesPieces(100, 5, 5) +
			"data: {\"usage\":{\"prompt_tokens\":100,\"total_tokens\":100,\"completion_tokens\":900}}\n\n" + testChutesPieceFrame(250), 100, 6},
		{"a broken end", testChutesInitFrame + testChutesPieces(100, 1, 9) + "data: {\"e2", 100, 9},
	} {
		t.Run(test.name, func(t *testing.T) {
			made := newTestTeeMade(t, func(writer http.ResponseWriter) { testChutesWrite(writer, test.answer) })
			_, charge, err := made.invokeFor(t, t.Context(), nil)
			made.checkCharged(t, charge, err, test.input, test.output)
		})
	}
}

// Counts past the model's limits, which a changed app could ask for, are settled at the limits and not given up.
func TestComputeTeeCountPastTheLimitsCostsTheLimits(t *testing.T) {
	made := newTestTeeMade(t, func(writer http.ResponseWriter) {
		testChutesWrite(writer, testChutesInitFrame+testChutesPieces(100, 900, 901))
	})
	_, charge, err := made.invokeFor(t, t.Context(), nil)
	made.checkCharged(t, charge, err, 100, uint64(made.terms.maxOutput))
}

// An answer nothing came of costs nothing: both holds are back at once. It is not told as a refusal and its request id
// stays spent, since the call may have run.
func TestComputeTeeEmptyAnswerGivesTheHoldsBack(t *testing.T) {
	for _, answer := range []string{"", testChutesInitFrame, testChutesInitFrame + testChutesPieceFrame(14),
		testChutesInitFrame + "data: {\"e2e_error\": \"failed\"}\n\n", "{\"e2e\": \"AAAA\", \"usage\": {}}\n"} {
		made := newTestTeeMade(t, func(writer http.ResponseWriter) { testChutesWrite(writer, answer) })
		_, charge, err := made.invokeFor(t, t.Context(), nil)
		exposure, held := made.accountStore.exposure()
		if charge != nil || !errors.Is(err, errComputeTeeUnserved) || errors.Is(err, errComputeTeeRefused) || len(made.counts) != 0 {
			t.Fatalf("answer %q: charged %+v, %v", answer, charge, err)
		}
		if !made.operations.finished || !made.operations.decision.release || made.operations.reopened || held != 0 ||
			exposure.heldUnits != 0 || exposure.unreflectedUnits != 0 || !made.accountStore.releasedRequestIds[made.operations.op.opKey] {
			t.Fatalf("answer %q: %d holds stayed: %+v", answer, held, exposure)
		}
	}
}

// A status that says Chutes refused the call counts as refused before it was sent: every 4xx, a 503 and a 529 leave
// neither the person's hold nor the account's, which is what a network's share counts, and the same request then runs on
// the next instance. Any other failure may have come after the call ran, so both holds stay for its recovery.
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
		if told := refusal.deviceStatus(); (status == 401 || status == 402 || status == 403) && told != 503 ||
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

// The measure of an answer without a count: a token a piece, more for one longer than the shortest, nothing for an end
// mark, and a request's input by its sealed length without the keys around it. A count takes the place of all of it.
func TestComputeChutesMeterMeasuresWhatNoCountCovers(t *testing.T) {
	settings := DefaultComputeChutesTeeSettings()
	for _, test := range []struct {
		name             string
		requestByteCount int
		frames           []string
		input, output    uint64
	}{
		{"one token a piece", 2300, []string{testChutesPieceFrame(255), testChutesPieceFrame(250), testChutesPieceFrame(262)}, 1, 3},
		{"many tokens in a piece", 2300, []string{testChutesPieceFrame(250), testChutesPieceFrame(306)}, 1, 1 + 1 + 10},
		{"an end mark", 2300, []string{testChutesPieceFrame(250), testChutesPieceFrame(14)}, 1, 1},
		{"a long request", 2300 + 3000, []string{testChutesPieceFrame(250)}, 2001, 1},
		{"pieces after the last count", 2300 + 3000, []string{testChutesCountFrame(700, 30), testChutesPieceFrame(250),
			testChutesPieceFrame(250), testChutesPieceFrame(250)}, 700, 32},
		{"counts to the end", 2300 + 3000, []string{testChutesPieceFrame(250), testChutesPieceFrame(250),
			testChutesCountFrame(700, 30), testChutesPieceFrame(4000)}, 700, 30},
	} {
		meter := &computeChutesMeter{settings: settings, requestByteCount: test.requestByteCount}
		for _, frame := range test.frames {
			meter.frame([]byte(frame))
		}
		usage, came := meter.passed()
		if !came || usage.State != ComputeUsageFinished || usage.InputTokens != test.input || usage.OutputTokens != test.output {
			t.Errorf("%s: %+v, %v, want %d in and %d out", test.name, usage, came, test.input, test.output)
		}
	}
	if usage, came := (&computeChutesMeter{settings: settings, requestByteCount: 9000}).passed(); came || usage != (ComputeUsage{}) {
		t.Errorf("an answer nothing came of measures %+v", usage)
	}
}
