// The coin rails beside Monero's (TIER-6): Zcash's two daemons over a scripted chain, the log, the faults and the named
// error every rail keeps, the rates' three pages, and a USDC payment delivered twice.

package computetest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Calls method on a Zcash daemon under the rail's credentials: its result, its JSON-RPC error's code and its status.
func testZcashCall(t *testing.T, rail *FakeZcashRail, url string, method string, params []any, result any) (int, int, error) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "1.0", "id": "0", "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth(rail.Settings().User, rail.Settings().Password)
	// a connection of its own, so no kept one hides a drop
	response, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(request)
	if err != nil {
		return 0, 0, err
	}
	defer response.Body.Close()
	envelope := struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code int `json:"code"`
		} `json:"error"`
	}{}
	if response.StatusCode == http.StatusServiceUnavailable {
		return 0, response.StatusCode, nil
	}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error != nil {
		return envelope.Error.Code, response.StatusCode, nil
	}
	if result != nil {
		if err := json.Unmarshal(envelope.Result, result); err != nil {
			t.Fatal(err)
		}
	}
	return 0, response.StatusCode, nil
}

type testZcashEntry struct {
	TxId          string `json:"txid"`
	Status        string `json:"status"`
	Confirmations int    `json:"confirmations"`
	BlockHeight   uint64 `json:"blockheight"`
	AmountZat     uint64 `json:"amountZat"`
	Pool          string `json:"pool"`
}

// A Zcash invoice's address paid, mined to its credit depth, mined again after a reorg and orphaned, as the scanner
// and the reconciler read each.
func TestFakeZcashRailScriptsTheChain(t *testing.T) {
	rail := NewFakeZcashRail(nil, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
	defer rail.Close()
	issue := func(params ...any) (string, uint64, int) {
		t.Helper()
		answer := struct {
			Address string `json:"address"`
			Index   uint64 `json:"diversifier_index"`
		}{}
		code, _, err := testZcashCall(t, rail, rail.WalletRpcUrl(), "z_getaddressforaccount", append([]any{0, []string{"sapling", "orchard"}}, params...), &answer)
		connect.AssertEqual(t, err, nil)
		return answer.Address, answer.Index, code
	}
	address, index, _ := issue()
	other, _, _ := issue()
	again, _, _ := issue(index)
	connect.AssertEqual(t, again, address)
	connect.AssertEqual(t, address != other && address[:6] == "utest1" && len(address) == 134, true)
	_, _, code := issue(index + 1)
	connect.AssertEqual(t, code, -4)

	list := func(start uint64) []testZcashEntry {
		t.Helper()
		entries := []testZcashEntry{}
		code, _, err := testZcashCall(t, rail, rail.WalletRpcUrl(), "z_listtransactions", []any{1000, 0, nil, start}, &entries)
		connect.AssertEqual(t, err, nil)
		connect.AssertEqual(t, code, 0)
		return entries
	}
	txId, err := rail.Pay(address, 250_000_000)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, list(rail.Height()+1), []testZcashEntry{{TxId: txId, Status: "unmined", AmountZat: 250_000_000, Pool: "orchard"}})
	rail.Mine(10)
	connect.AssertEqual(t, list(0), []testZcashEntry{{TxId: txId, Status: "mined", Confirmations: 10, BlockHeight: 2001, AmountZat: 250_000_000, Pool: "ironwood"}})
	connect.AssertEqual(t, len(list(2002)), 0)
	connect.AssertEqual(t, rail.Reorg(txId), nil)
	connect.AssertEqual(t, errors.Is(rail.Reorg(txId), ErrFakeStoreState), true)
	rail.Mine(1)
	connect.AssertEqual(t, list(2002)[0].BlockHeight, uint64(2011))
	info := struct {
		Chain  string `json:"chain"`
		Blocks uint64 `json:"blocks"`
	}{}
	testZcashCall(t, rail, rail.NodeRpcUrl(), "getblockchaininfo", []any{}, &info)
	connect.AssertEqual(t, info.Chain, "test")
	connect.AssertEqual(t, info.Blocks, uint64(2011))
	connect.AssertEqual(t, rail.Orphan(txId), nil)
	code, _, _ = testZcashCall(t, rail, rail.WalletRpcUrl(), "gettransaction", []any{txId}, nil)
	connect.AssertEqual(t, code, -5)
	_, err = rail.Pay("utest1nobody", 1)
	connect.AssertEqual(t, errors.Is(err, ErrFakeStoreUnknown), true)
	connect.AssertEqual(t, rail.Unscripted(), nil)
}

// An outage does nothing, a lost answer does the work, each counted where it acted; a method no script answers is -32601
// and a named error at the end; and a wrong password is refused before any of it.
func TestFakeCryptoRailKeepsItsRequestsAndActsItsFaults(t *testing.T) {
	rail := NewFakeZcashRail(nil, nil)
	defer rail.Close()
	address := []any{0, []string{"sapling", "orchard"}}
	connect.AssertEqual(t, rail.Arm(FakeCryptoRailFaultDown, "wallet", "", 1), nil)
	_, status, err := testZcashCall(t, rail, rail.NodeRpcUrl(), "getblockchaininfo", []any{}, nil)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, status, http.StatusOK)
	_, status, _ = testZcashCall(t, rail, rail.WalletRpcUrl(), "z_getaddressforaccount", address, nil)
	connect.AssertEqual(t, status, http.StatusServiceUnavailable)
	connect.AssertEqual(t, rail.Arm(FakeCryptoRailFaultAnswerLost, "wallet", "z_getaddressforaccount", 1), nil)
	if _, _, err := testZcashCall(t, rail, rail.WalletRpcUrl(), "z_getaddressforaccount", address, nil); err == nil {
		t.Fatal("the lost answer arrived")
	}
	issued := struct {
		Index uint64 `json:"diversifier_index"`
	}{}
	testZcashCall(t, rail, rail.WalletRpcUrl(), "z_getaddressforaccount", address, &issued)
	// the second: the lost answer's address was issued, and the outage's was not
	connect.AssertEqual(t, issued.Index, uint64(114))
	connect.AssertEqual(t, rail.Acted(FakeCryptoRailFaultDown), 1)
	connect.AssertEqual(t, rail.Acted(FakeCryptoRailFaultAnswerLost), 1)
	connect.AssertEqual(t, rail.Unscripted(), nil)

	code, status, _ := testZcashCall(t, rail, rail.WalletRpcUrl(), "z_sendmany", []any{}, nil)
	connect.AssertEqual(t, code, -32601)
	connect.AssertEqual(t, status, http.StatusNotFound)
	connect.AssertEqual(t, errors.Is(rail.Unscripted(), ErrFakeCryptoRailUnscripted), true)
	requests := rail.Requests()
	connect.AssertEqual(t, len(requests), 5)
	connect.AssertEqual(t, requests[2].Fault, FakeCryptoRailFaultAnswerLost)
	connect.AssertEqual(t, requests[4].Method, "z_sendmany")
	connect.AssertEqual(t, errors.Is(rail.Arm("slow", "", "", 1), ErrFakeStoreFault), true)

	stranger := NewFakeZcashRail(&FakeZcashRailSettings{Network: FakeCryptoRailTestnet, User: "stranger", Password: "stranger", Seed: "stranger", RequestMaxByteCount: 1024}, nil)
	defer stranger.Close()
	request, _ := http.NewRequest(http.MethodPost, rail.WalletRpcUrl(), bytes.NewReader([]byte(`{}`)))
	request.SetBasicAuth(stranger.Settings().User, stranger.Settings().Password)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	connect.AssertEqual(t, response.StatusCode, http.StatusUnauthorized)
	connect.AssertEqual(t, len(rail.Requests()), 5)
}

// Monero's daemons and Bitcoin's two sources fail as Zcash's do: an outage issues no address, a lost answer issues one
// the caller never heard of, each counted where it acted, on the source it was armed on alone.
func TestFakeCryptoRailFaultsActOnEveryRail(t *testing.T) {
	monero := NewFakeCryptoRail(nil, nil)
	defer monero.Close()
	bitcoin := NewFakeBitcoinRail(nil, nil)
	defer bitcoin.Close()
	client := &testCryptoRailClient{t: t, rail: monero, rpcUrl: monero.WalletRpcUrl()}
	_, account := testBitcoinCoinbase(t, bitcoin, http.MethodGet, "/v2/accounts/BTC", "", "Bearer a.b.c")
	for _, rail := range []struct {
		name     string
		requests *FakeCryptoRailRequests
		daemon   string
		method   string
		// asks for an address: the answer's status, or the connection's error
		ask func() (int, error)
		// the addresses issued so far
		issued func() int
	}{
		{"monero", monero.FakeCryptoRailRequests, "wallet", "create_address", func() (int, error) {
			response, err := client.send("create_address", map[string]any{"account_index": 0})
			if err != nil {
				return 0, err
			}
			response.Body.Close()
			return response.StatusCode, nil
		}, func() int {
			monero.stateLock.Lock()
			defer monero.stateLock.Unlock()
			// the first is the primary
			return len(monero.addresses) - 1
		}},
		{"bitcoin", bitcoin.FakeCryptoRailRequests, "coinbase", "address", func() (int, error) {
			request, err := http.NewRequest(http.MethodPost, bitcoin.Url()+"/v2/accounts/"+account["id"].(string)+"/addresses", strings.NewReader(`{"name":"deposit","network":"bitcoin"}`))
			if err != nil {
				return 0, err
			}
			request.Header.Set("Authorization", "Bearer a.b.c")
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				return 0, err
			}
			response.Body.Close()
			return response.StatusCode, nil
		}, func() int {
			bitcoin.stateLock.Lock()
			defer bitcoin.stateLock.Unlock()
			return len(bitcoin.addresses)
		}},
	} {
		connect.AssertEqual(t, rail.requests.Arm(FakeCryptoRailFaultDown, "another source", "", 1), nil)
		connect.AssertEqual(t, rail.requests.Arm(FakeCryptoRailFaultDown, rail.daemon, rail.method, 1), nil)
		status, err := rail.ask()
		if err != nil || status != http.StatusServiceUnavailable || rail.issued() != 0 {
			t.Fatalf("%s down: %d %v, %d issued", rail.name, status, err, rail.issued())
		}
		connect.AssertEqual(t, rail.requests.Arm(FakeCryptoRailFaultAnswerLost, rail.daemon, rail.method, 1), nil)
		if status, err := rail.ask(); err == nil || rail.issued() != 1 {
			t.Fatalf("%s's lost answer: %d, %d issued", rail.name, status, rail.issued())
		}
		status, err = rail.ask()
		if err != nil || status != http.StatusOK || rail.issued() != 2 {
			t.Fatalf("%s after its faults: %d %v, %d issued", rail.name, status, err, rail.issued())
		}
		connect.AssertEqual(t, [2]int{rail.requests.Acted(FakeCryptoRailFaultDown), rail.requests.Acted(FakeCryptoRailFaultAnswerLost)}, [2]int{1, 1})
		connect.AssertEqual(t, rail.requests.Calls(rail.daemon, rail.method), 3)
		connect.AssertEqual(t, rail.requests.Unscripted(), nil)
	}
	testBitcoinCoinbase(t, bitcoin, http.MethodGet, "/v2/accounts/DOGE", "", "Bearer a.b.c")
	testBitcoinCall(t, bitcoin, "sendrawtransaction", `[]`)
	connect.AssertEqual(t, errors.Is(bitcoin.Unscripted(), ErrFakeCryptoRailUnscripted), true)
	connect.AssertEqual(t, bitcoin.Unserved(), []string{"coinbase/GET /v2/accounts/DOGE", "node/sendrawtransaction"})
}

// Every source answers a coin's one rate until one is made to differ, and a coin with no rate is a named error.
func TestFakeCryptoRatesAnswerEverySource(t *testing.T) {
	rates := NewFakeCryptoRates(map[string]float64{"XMR": 200, "ZEC": 50.5}, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
	defer rates.Close()
	read := func(path string) (int, map[string]any) {
		t.Helper()
		response, err := http.Get(rates.Url() + path)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		answer := map[string]any{}
		json.NewDecoder(response.Body).Decode(&answer)
		return response.StatusCode, answer
	}
	kraken := func() any {
		_, answer := read("/0/public/Ticker?pair=XMRUSD")
		return answer["result"].(map[string]any)["XMRUSD"].(map[string]any)["c"].([]any)[0]
	}
	connect.AssertEqual(t, kraken(), any("200"))
	_, answer := read("/api/v3/simple/price?ids=monero&vs_currencies=usd")
	connect.AssertEqual(t, answer["monero"].(map[string]any)["usd"], any(float64(200)))
	_, answer = read("/v2/exchange-rates?currency=ZEC")
	connect.AssertEqual(t, answer["data"].(map[string]any)["rates"].(map[string]any)["USD"], any("50.5"))
	rates.SetSourceRate(FakeCryptoRateKraken, "XMR", 260)
	connect.AssertEqual(t, kraken(), any("260"))
	rates.SetSourceRate(FakeCryptoRateKraken, "XMR", 0)
	connect.AssertEqual(t, kraken(), any("200"))
	connect.AssertEqual(t, rates.Asked(FakeCryptoRateKraken, "XMR"), 3)
	connect.AssertEqual(t, rates.Unscripted(), nil)
	status, _ := read("/v2/exchange-rates?currency=BTC")
	connect.AssertEqual(t, status, http.StatusNotFound)
	connect.AssertEqual(t, errors.Is(rates.Unscripted(), ErrFakeCryptoRailUnscripted), true)
}

// One USDC transfer, delivered twice, is one signature naming the invoice's recipient and reference under the webhook's
// secret.
func TestFakeUsdcRailDeliversOnePaymentTwice(t *testing.T) {
	bodies, secrets := [][]byte{}, []string{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body := bytes.Buffer{}
		body.ReadFrom(request.Body)
		bodies, secrets = append(bodies, body.Bytes()), append(secrets, request.Header.Get("Authorization"))
	}))
	defer server.Close()
	settings := DefaultFakeUsdcRailSettings("synthetic-usdc-mint")
	rail := NewFakeUsdcRail(settings, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()))
	signature, err := rail.Pay("synthetic-recipient", "synthetic-reference", 25_000_000)
	connect.AssertEqual(t, err, nil)
	for range 2 {
		status, err := rail.Deliver(context.Background(), nil, server.URL, signature)
		connect.AssertEqual(t, err, nil)
		connect.AssertEqual(t, status, http.StatusOK)
	}
	connect.AssertEqual(t, rail.Delivered(signature), 2)
	connect.AssertEqual(t, bytes.Equal(bodies[0], bodies[1]), true)
	connect.AssertEqual(t, secrets[1], settings.WebhookAuthHeader)
	transactions := []struct {
		Signature   string `json:"signature"`
		AccountData []struct {
			Account string `json:"account"`
		} `json:"accountData"`
		TokenTransfers []struct {
			Mint            string  `json:"mint"`
			FromUserAccount string  `json:"fromUserAccount"`
			ToUserAccount   string  `json:"toUserAccount"`
			TokenAmount     float64 `json:"tokenAmount"`
		} `json:"tokenTransfers"`
	}{}
	connect.AssertEqual(t, json.Unmarshal(bodies[0], &transactions), nil)
	connect.AssertEqual(t, transactions[0].Signature, signature)
	connect.AssertEqual(t, transactions[0].AccountData[2].Account, "synthetic-reference")
	connect.AssertEqual(t, transactions[0].TokenTransfers[0].TokenAmount, 25.0)
	connect.AssertEqual(t, transactions[0].TokenTransfers[0].ToUserAccount, "synthetic-recipient")
	connect.AssertNotEqual(t, rail.Sender(signature), "")
	connect.AssertEqual(t, transactions[0].TokenTransfers[0].FromUserAccount, rail.Sender(signature))
	connect.AssertEqual(t, rail.Sender("unknown"), "")
	if _, err := rail.Pay("", "", 1); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a payment to no one: %v", err)
	}
	if _, err := rail.Deliver(context.Background(), nil, server.URL, "unknown"); !errors.Is(err, ErrFakeStoreUnknown) {
		t.Fatalf("an unknown payment delivered: %v", err)
	}
}
