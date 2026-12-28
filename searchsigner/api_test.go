package searchsigner

// SearchSigner.Handler (SRCH-M13-03; DESIGN-COMPUTE §14.2): the four routes the broker's client calls, with
// deterministic protobuf bodies, and every answer but 200 bodiless.

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Serves one request, answering the recorder.
func (self *testSearchSignerWorld) serve(method string, path string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "https://searchsigner.example"+path, bytes.NewReader(body))
	request.Header.Set("Content-Type", searchSignerContentType)
	recorder := httptest.NewRecorder()
	self.signer.Handler().ServeHTTP(recorder, request)
	return recorder
}

func testSearchSignerMarshal(t testing.TB, message proto.Message) []byte {
	t.Helper()
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A sign through the API: the sealed authorization the device opens; a report's pull and its answer; a day's totals.
func TestSearchSignerApiRoutes(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	payTo := testSearchSignerAddress("payee")
	nonce := testSearchSignerNonce("one")
	sealed, key := world.seal(payTo, nonce, 10_000)
	recorder := world.serve(http.MethodPost, SearchSignerSignPath, testSearchSignerMarshal(t, &protocol.SearchSignRequest{
		Ticket: testSearchSignerTicket("one"), Amount: 10_000, MinuteS: world.minuteS(), SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel,
	}))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != searchSignerContentType {
		t.Fatalf("sign answered %d %q", recorder.Code, recorder.Header().Get("Content-Type"))
	}
	response := &protocol.SearchSignResponse{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), response); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.WebSearchOpenAuthorization(key, response.GetSealedAuthorization()); err != nil {
		t.Fatalf("the API's answer does not open: %v", err)
	}

	recorder = world.serve(http.MethodPost, SearchSignerReportsPath, nil)
	reports := &protocol.SearchSignerReports{}
	if recorder.Code != http.StatusOK || proto.Unmarshal(recorder.Body.Bytes(), reports) != nil || len(reports.GetReports()) != 0 {
		t.Fatalf("an open authorization was reported: %d %v", recorder.Code, reports)
	}
	recorder = world.serve(http.MethodPost, SearchSignerAnswersPath, testSearchSignerMarshal(t, &protocol.SearchSignerAnswers{}))
	if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 {
		t.Fatalf("answers answered %d with %d bytes", recorder.Code, recorder.Body.Len())
	}
	dayS := world.minuteS() - world.minuteS()%(24*60*60)
	recorder = world.serve(http.MethodPost, SearchSignerDayPath, testSearchSignerMarshal(t, &protocol.SearchSignerDayRequest{DayS: dayS}))
	day := &protocol.SearchSignerDay{}
	if recorder.Code != http.StatusOK || proto.Unmarshal(recorder.Body.Bytes(), day) != nil || day.GetIssuedCount() != 1 || day.GetDayS() != dayS {
		t.Fatalf("the day answered %d %v", recorder.Code, day)
	}
}

// A path no route takes 404, another method 405, a body past its bound 413, one that does not parse or is not of its
// format 400, a store that cannot say 503: each bodiless.
func TestSearchSignerApiRefusals(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	sealed, _ := world.seal(testSearchSignerAddress("payee"), testSearchSignerNonce("one"), 10_000)
	shortTicket := testSearchSignerMarshal(t, &protocol.SearchSignRequest{Ticket: make([]byte, 31), Amount: 10_000, MinuteS: world.minuteS(), SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel})
	offMinute := testSearchSignerMarshal(t, &protocol.SearchSignRequest{Ticket: testSearchSignerTicket("one"), Amount: 10_000, MinuteS: world.minuteS() + 1, SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel})
	cases := []struct {
		method string
		path   string
		body   []byte
		code   int
	}{
		{method: http.MethodPost, path: "/v1/other", code: http.StatusNotFound},
		{method: http.MethodGet, path: SearchSignerSignPath, code: http.StatusMethodNotAllowed},
		{method: http.MethodPost, path: SearchSignerSignPath, body: bytes.Repeat([]byte{1}, int(world.settings.RequestMaxByteCount)+1), code: http.StatusRequestEntityTooLarge},
		{method: http.MethodPost, path: SearchSignerSignPath, body: []byte{0xff, 0xff, 0xff}, code: http.StatusBadRequest},
		{method: http.MethodPost, path: SearchSignerSignPath, body: shortTicket, code: http.StatusBadRequest},
		{method: http.MethodPost, path: SearchSignerSignPath, body: offMinute, code: http.StatusBadRequest},
		{method: http.MethodPost, path: SearchSignerReportsPath, body: []byte{1}, code: http.StatusBadRequest},
		{method: http.MethodPost, path: SearchSignerDayPath, body: testSearchSignerMarshal(t, &protocol.SearchSignerDayRequest{DayS: 1}), code: http.StatusBadRequest},
	}
	for _, c := range cases {
		recorder := world.serve(c.method, c.path, c.body)
		if recorder.Code != c.code || recorder.Body.Len() != 0 {
			t.Errorf("%s %s answered %d with %d bytes, want %d", c.method, c.path, recorder.Code, recorder.Body.Len(), c.code)
		}
	}
	world.store.stateLock.Lock()
	world.store.failing = errors.New("the database does not answer")
	world.store.stateLock.Unlock()
	recorder := world.serve(http.MethodPost, SearchSignerReportsPath, nil)
	if recorder.Code != http.StatusServiceUnavailable || recorder.Body.Len() != 0 {
		t.Fatalf("a failing store answered %d with %d bytes", recorder.Code, recorder.Body.Len())
	}
	if lines := world.log.Lines(); 0 < len(lines) && strings.Contains(strings.Join(lines, "\n"), "/v1/") {
		t.Fatalf("a request was logged: %q", lines)
	}
}
