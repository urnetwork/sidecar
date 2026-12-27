package searchsigner_test

// The signer's Base reader (SRCH-M13-04; DESIGN-COMPUTE §21.5's Base read twice): the JSON-RPC client holds every
// answer to its format and bound before anything reads it, never shows its URL, and the reader takes a fact about a
// block only where every source agrees.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/searchsigner"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A source whose every call is answered by answer, given the call's id and method: a provider's answer as the test
// writes it.
func newTestScriptedSource(t testing.TB, settings *searchsigner.SearchSignerSettings, answer func(id json.RawMessage, method string) (int, string)) searchsigner.SearchBaseSource {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		request := struct {
			Id     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}{}
		json.Unmarshal(body, &request)
		status, text := answer(request.Id, request.Method)
		w.WriteHeader(status)
		io.WriteString(w, text)
	}))
	t.Cleanup(server.Close)
	source, err := searchsigner.NewSearchBaseRpcSource("scripted", server.URL+"/v2/secret-key-in-path", server.Client(), settings)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

// A redirect is the source's answer and followed nowhere: net/http would name the source's URL, whose path holds the
// provider's key, to its target as the Referer.
func TestSearchBaseSourceFollowsNoRedirect(t *testing.T) {
	var followed atomic.Int64
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
	}))
	defer target.Close()
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		moved := httptest.NewTLSServer(http.RedirectHandler(target.URL, status))
		defer moved.Close()
		source, err := searchsigner.NewSearchBaseRpcSource("moved", moved.URL+"/v2/secret-key-in-path", moved.Client(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := source.Transaction(t.Context(), [32]byte{1}); !errors.Is(err, searchsigner.ErrSearchBaseRpc) || !strings.HasSuffix(err.Error(), fmt.Sprintf("answered %d", status)) {
			t.Errorf("a call redirected with %d came to %v", status, err)
		}
	}
	if count := followed.Load(); count != 0 {
		t.Errorf("the redirect's target got %d requests", count)
	}
}

const (
	testHash32  = "0x" + "11111111111111111111111111111111" + "11111111111111111111111111111111"
	testHash31  = "0x" + "11111111111111111111111111111111" + "111111111111111111111111111111"
	testAddress = "0x" + "2222222222222222222222222222222222222222"
)

// A block answer with these fields, under the call's id.
func testBlockAnswer(id json.RawMessage, number string, hash string, timestamp string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"number":%q,"hash":%q,"parentHash":%q,"timestamp":%q}}`, id, number, hash, testHash32, timestamp)
}

// Oversized, malformed and wrong-width answers each refused as ErrSearchBaseRpc, none naming the URL.
func TestSearchBaseReaderBounds(t *testing.T) {
	settings := searchsigner.DefaultSearchSignerSettings()
	settings.BaseAnswerMaxByteCount = 2 * 1024
	settings.BaseLogMaxCount = 2
	ctx := context.Background()
	blockCases := []struct {
		name   string
		answer func(id json.RawMessage) (int, string)
	}{
		{name: "oversized", answer: func(id json.RawMessage) (int, string) {
			return 200, testBlockAnswer(id, "0x1", testHash32, "0x1") + strings.Repeat(" ", 4*1024)
		}},
		{name: "not json", answer: func(id json.RawMessage) (int, string) { return 200, "<html>" }},
		{name: "another id", answer: func(id json.RawMessage) (int, string) {
			return 200, testBlockAnswer(json.RawMessage("999"), "0x1", testHash32, "0x1")
		}},
		{name: "another version", answer: func(id json.RawMessage) (int, string) {
			return 200, strings.Replace(testBlockAnswer(id, "0x1", testHash32, "0x1"), `"2.0"`, `"1.0"`, 1)
		}},
		{name: "an error", answer: func(id json.RawMessage) (int, string) {
			return 200, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"header not found"}}`, id)
		}},
		{name: "a status", answer: func(id json.RawMessage) (int, string) { return 500, "" }},
		{name: "a short hash", answer: func(id json.RawMessage) (int, string) { return 200, testBlockAnswer(id, "0x1", testHash31, "0x1") }},
		{name: "a leading zero", answer: func(id json.RawMessage) (int, string) { return 200, testBlockAnswer(id, "0x01", testHash32, "0x1") }},
		{name: "past 64 bits", answer: func(id json.RawMessage) (int, string) {
			return 200, testBlockAnswer(id, "0x10000000000000000", testHash32, "0x1")
		}},
		{name: "no time", answer: func(id json.RawMessage) (int, string) { return 200, testBlockAnswer(id, "0x1", testHash32, "") }},
		{name: "another block", answer: func(id json.RawMessage) (int, string) { return 200, testBlockAnswer(id, "0x2", testHash32, "0x1") }},
	}
	for _, c := range blockCases {
		answer := c.answer
		source := newTestScriptedSource(t, settings, func(id json.RawMessage, method string) (int, string) { return answer(id) })
		_, err := source.Block(ctx, searchsigner.SearchBaseBlockRef{Number: 1})
		if !errors.Is(err, searchsigner.ErrSearchBaseRpc) {
			t.Errorf("%s: answered %v", c.name, err)
		} else if strings.Contains(err.Error(), "secret-key-in-path") {
			t.Errorf("%s: the error shows the URL", c.name)
		}
	}
	good := newTestScriptedSource(t, settings, func(id json.RawMessage, method string) (int, string) {
		return 200, testBlockAnswer(id, "0x1", testHash32, "0x6553f100")
	})
	block, err := good.Block(ctx, searchsigner.SearchBaseBlockRef{Number: 1})
	if err != nil || block.Number != 1 || block.TimeS != 0x6553f100 {
		t.Fatalf("a good block answered %+v %v", block, err)
	}

	logLine := func(removed bool, topic string, address string, blockHash string, data string) string {
		return fmt.Sprintf(`{"address":%q,"topics":[%q],"data":%q,"blockNumber":"0x1","blockHash":%q,"transactionHash":%q,"transactionIndex":"0x0","logIndex":"0x0","removed":%t}`,
			address, topic, data, blockHash, testHash32, removed)
	}
	logCases := []struct {
		name string
		logs string
	}{
		{name: "removed", logs: logLine(true, testHash32, testAddress, testHash32, "0x")},
		{name: "a short topic", logs: logLine(false, testHash31, testAddress, testHash32, "0x")},
		{name: "a short address", logs: logLine(false, testHash32, "0x22", testHash32, "0x")},
		{name: "another block", logs: logLine(false, testHash32, testAddress, "0x"+strings.Repeat("33", 32), "0x")},
		{name: "odd data", logs: logLine(false, testHash32, testAddress, testHash32, "0x123")},
		{name: "another contract", logs: logLine(false, testHash32, "0x"+strings.Repeat("44", 20), testHash32, "0x")},
		{name: "too many", logs: strings.Repeat(logLine(false, testHash32, testAddress, testHash32, "0x")+",", 2) + logLine(false, testHash32, testAddress, testHash32, "0x")},
	}
	var blockHash [32]byte
	for i := range blockHash {
		blockHash[i] = 0x11
	}
	contract, _ := sidecar.ParseWebSearchAddress(testAddress)
	for _, c := range logCases {
		logs := c.logs
		source := newTestScriptedSource(t, settings, func(id json.RawMessage, method string) (int, string) {
			return 200, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":[%s]}`, id, logs)
		})
		_, err := source.Logs(ctx, &searchsigner.SearchBaseLogFilter{BlockHash: &blockHash, Address: contract})
		if !errors.Is(err, searchsigner.ErrSearchBaseRpc) {
			t.Errorf("logs %s: answered %v", c.name, err)
		}
	}

	pending := newTestScriptedSource(t, settings, func(id json.RawMessage, method string) (int, string) {
		return 200, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"hash":%q,"from":%q,"blockNumber":null}}`, id, testHash32, testAddress)
	})
	if _, err := pending.Transaction(ctx, blockHash); !errors.Is(err, searchsigner.ErrSearchBaseRpc) {
		t.Errorf("a pending transaction answered %v", err)
	}
	shortWord := newTestScriptedSource(t, settings, func(id json.RawMessage, method string) (int, string) {
		return 200, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":"0x01"}`, id)
	})
	if _, err := shortWord.TokenBalance(ctx, contract, contract, searchsigner.SearchBaseBlockRef{Tag: searchsigner.SearchBaseTagLatest}); !errors.Is(err, searchsigner.ErrSearchBaseRpc) {
		t.Errorf("a short balanceOf word answered %v", err)
	}
	if _, err := searchsigner.NewSearchBaseRpcSource("plain", "http://base.example/key", http.DefaultClient, settings); err == nil {
		t.Error("a plain-http source was taken")
	}
}

// The reader over FakeBase's two sources: the finalized head is the lower of the two, a block's fields and logs must
// agree, and a payee's state reads from either.
func TestSearchBaseReaderAgreement(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	base, err := computetest.NewFakeBase(&computetest.FakeBaseArgs{Clock: clock, Seed: "reader"})
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	settings := searchsigner.DefaultSearchSignerSettings()
	reader, err := searchsigner.NewSearchBaseReader(testSettleSources(t, base, settings), settings)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base.Mine(5)
	if err := base.Finalize(4); err != nil {
		t.Fatal(err)
	}
	base.Source(computetest.FakeBaseAlchemy).SetLag(2)
	if finalized, err := reader.Finalized(ctx); err != nil || finalized != 3 {
		t.Fatalf("the agreed finalized head is %d (%v), want the lagging source's 3", finalized, err)
	}
	if block, err := reader.AgreedBlock(ctx, 2); err != nil || block.Number != 2 {
		t.Fatalf("block 2: %+v %v", block, err)
	}
	base.Source(computetest.FakeBaseCdp).Disagree(2)
	if _, err := reader.AgreedBlock(ctx, 2); !errors.Is(err, searchsigner.ErrSearchBaseDisagree) {
		t.Fatalf("a disagreement answered %v", err)
	}
	base.Source(computetest.FakeBaseCdp).Agree()
	payee := searchsigner.DrawAddress("fresh payee")
	state, err := reader.PayeeState(ctx, payee, sidecar.WebSearchAddress(base.Usdc()))
	if err != nil || !state.Fresh() {
		t.Fatalf("a fresh payee reads %+v %v", state, err)
	}
	base.SetTransactionCount(computetest.FakeEvmAddress(payee), 1)
	base.Source(computetest.FakeBaseCdp).SetDown(true)
	state, err = reader.PayeeState(ctx, payee, sidecar.WebSearchAddress(base.Usdc()))
	if err != nil || state.Fresh() || state.TransactionCount != 1 {
		t.Fatalf("a payee with a past reads %+v %v from the source still up", state, err)
	}
	base.Source(computetest.FakeBaseAlchemy).SetDown(true)
	if _, err := reader.PayeeState(ctx, payee, sidecar.WebSearchAddress(base.Usdc())); err == nil {
		t.Fatal("no source up, yet a payee's state read")
	}
	single, err := searchsigner.NewSearchBaseReader(testSettleSources(t, base, settings)[:1], settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := single.Finalized(ctx); !errors.Is(err, searchsigner.ErrSearchBaseSources) {
		t.Fatalf("one source finalized a block: %v", err)
	}
}
