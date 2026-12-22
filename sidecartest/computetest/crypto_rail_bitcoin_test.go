package computetest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// One JSON-RPC call to the rail's node: its result, or its error's code.
func testBitcoinCall(t *testing.T, rail *FakeBitcoinRail, method string, params string) (map[string]any, any, int) {
	t.Helper()
	response, err := http.Post(rail.Url(), "application/json", bytes.NewReader(fmt.Appendf(nil, `{"jsonrpc":"2.0","id":7,"method":%q,"params":%s}`, method, params)))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer struct {
		Result any `json:"result"`
		Error  struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(response.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	object, _ := answer.Result.(map[string]any)
	return object, answer.Result, answer.Error.Code
}

// One signed request to the rail's Coinbase: its status and data.
func testBitcoinCoinbase(t *testing.T, rail *FakeBitcoinRail, method string, path string, body string, token string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(method, rail.Url()+path, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Data map[string]any `json:"data"`
	}
	json.Unmarshal(encoded, &answer)
	return response.StatusCode, answer.Data
}

// A payment to an address Coinbase made is in the mempool, then in the first new block with its confirmations counted from
// the tip, and once orphaned is in neither: its block and those above are others of the same heights, whose chain still
// links, and a payment mined after it stays.
func TestFakeBitcoinRailMinesAndOrphansAPayment(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
	rail := NewFakeBitcoinRail(nil, clock)
	defer rail.Close()
	if status, _ := testBitcoinCoinbase(t, rail, http.MethodGet, "/v2/accounts/BTC", "", ""); status != http.StatusUnauthorized {
		t.Fatalf("an unsigned request: HTTP %d", status)
	}
	_, account := testBitcoinCoinbase(t, rail, http.MethodGet, "/v2/accounts/BTC", "", "Bearer a.b.c")
	addresses := []string{}
	for _, name := range []string{"first", "second"} {
		status, made := testBitcoinCoinbase(t, rail, http.MethodPost, fmt.Sprintf("/v2/accounts/%s/addresses", account["id"]), `{"name":"`+name+`","network":"bitcoin"}`, "Bearer a.b.c")
		if status != http.StatusOK || made["network"] != "bitcoin" || made["name"] != name {
			t.Fatalf("a deposit address: HTTP %d %v", status, made)
		}
		addresses = append(addresses, made["address"].(string))
	}
	// BIP 173's own vector, of the same encoder
	if len(addresses[0]) != 42 || addresses[0] == addresses[1] || fakeBech32Polymod([]byte{3, 3, 0, 2, 3, 0, 14, 20, 15, 7, 13, 26, 0, 25, 18, 6, 11, 13, 8, 21, 4, 20, 3, 17, 2, 29, 3, 12, 29, 3, 4, 15, 24, 20, 6, 14, 30, 22, 12, 7, 9, 17, 11, 21}) != fakeBech32Constant {
		t.Fatalf("the addresses %v", addresses)
	}

	if _, err := rail.Pay("bc1qunknown", 1); err == nil {
		t.Fatal("an address nobody made was paid")
	}
	txId, err := rail.Pay(addresses[0], 25_125_000)
	if err != nil {
		t.Fatal(err)
	}
	if waiting, _, _ := testBitcoinCall(t, rail, "getrawtransaction", `["`+txId+`",2]`); waiting["blockhash"] != nil {
		t.Fatalf("a waiting payment names a block: %v", waiting)
	}
	rail.Mine(1)
	other, err := rail.Pay(addresses[1], 1)
	if err != nil {
		t.Fatal(err)
	}
	rail.Mine(2)
	mined, _, _ := testBitcoinCall(t, rail, "getrawtransaction", `["`+txId+`",2]`)
	output := mined["vout"].([]any)[0].(map[string]any)
	sender := mined["vin"].([]any)[0].(map[string]any)["prevout"].(map[string]any)["scriptPubKey"].(map[string]any)["address"]
	if mined["confirmations"] != float64(3) || mined["blocktime"] != float64(clock.Now().Unix()) || output["value"] != 0.25125 || sender != rail.Sender(txId) {
		t.Fatalf("the mined payment: %v", mined)
	}
	_, before, _ := testBitcoinCall(t, rail, "getblockhash", `[3001]`)
	if block, _, _ := testBitcoinCall(t, rail, "getblock", fmt.Sprintf(`[%q,2]`, before)); block["height"] != float64(3001) || len(block["tx"].([]any)) != 1 {
		t.Fatalf("the payment's block: %v", block)
	}

	if err := rail.Orphan(txId); err != nil {
		t.Fatal(err)
	}
	if _, _, code := testBitcoinCall(t, rail, "getrawtransaction", `["`+txId+`",2]`); code != fakeBitcoinErrorNotFound {
		t.Fatalf("an orphaned payment answers %d", code)
	}
	info, _, _ := testBitcoinCall(t, rail, "getblockchaininfo", `[]`)
	_, after, _ := testBitcoinCall(t, rail, "getblockhash", `[3001]`)
	block, _, _ := testBitcoinCall(t, rail, "getblock", fmt.Sprintf(`[%q,2]`, after))
	_, parent, _ := testBitcoinCall(t, rail, "getblockhash", `[3000]`)
	if before == after || info["blocks"] != float64(3003) || len(block["tx"].([]any)) != 0 || block["previousblockhash"] != parent {
		t.Fatalf("the chain after a reorg: %v, %v", info, block)
	}
	if kept, _, _ := testBitcoinCall(t, rail, "getrawtransaction", `["`+other+`",2]`); kept["confirmations"] != float64(2) {
		t.Fatalf("the payment after the orphan: %v", kept)
	}
	if _, _, code := testBitcoinCall(t, rail, "sendrawtransaction", `[]`); code != fakeCryptoRailErrorNoMethod || len(rail.Unserved()) != 1 {
		t.Fatalf("a spend answers %d, kept %v", code, rail.Unserved())
	}
}
