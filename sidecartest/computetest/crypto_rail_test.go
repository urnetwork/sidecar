// Exercise transfers, confirmations and reorganization through a local wallet client.
package computetest

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// A JSON-RPC client of the fake rail for these tests: digest as server's cryptoRpcClient answers it, one nc a call.
type testCryptoRailClient struct {
	t      *testing.T
	rail   *FakeCryptoRail
	rpcUrl string
	nc     int
}

// Sends method with params under its digest: the answer as it came, or the connection's error.
func (self *testCryptoRailClient) send(method string, params any) (*http.Response, error) {
	self.t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "0", "method": method, "params": params})
	if err != nil {
		self.t.Fatal(err)
	}
	response, err := http.Post(self.rpcUrl, "application/json", bytes.NewReader(body))
	if err != nil {
		self.t.Fatal(err)
	}
	response.Body.Close()
	challenge := response.Header.Get("WWW-Authenticate")
	if response.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, `qop="auth"`) {
		self.t.Fatalf("an unauthenticated %s: %d %q", method, response.StatusCode, challenge)
	}
	nonce := challenge[strings.Index(challenge, `nonce="`)+len(`nonce="`):]
	nonce = nonce[:strings.Index(nonce, `"`)]
	settings := self.rail.Settings()
	parsed, _ := url.Parse(self.rpcUrl)
	self.nc += 1
	nc := fmt.Sprintf("%08x", self.nc)
	md5Hex := func(value string) string {
		sum := md5.Sum([]byte(value))
		return hex.EncodeToString(sum[:])
	}
	ha1 := md5Hex(settings.User + ":" + settings.Realm + ":" + settings.Password)
	ha2 := md5Hex(http.MethodPost + ":" + parsed.RequestURI())
	digest := md5Hex(ha1 + ":" + nonce + ":" + nc + ":synthetic-cnonce:auth:" + ha2)
	request, _ := http.NewRequest(http.MethodPost, self.rpcUrl, bytes.NewReader(body))
	request.Header.Set("Authorization", fmt.Sprintf(
		`Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=MD5, response="%s", qop=auth, nc=%s, cnonce="synthetic-cnonce"`,
		settings.User, settings.Realm, nonce, parsed.RequestURI(), digest, nc,
	))
	return http.DefaultClient.Do(request)
}

// Calls method with params, answering the result or the JSON-RPC error's code.
func (self *testCryptoRailClient) call(method string, params any, result any) int {
	self.t.Helper()
	response, err := self.send(method, params)
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		self.t.Fatalf("%s: %d", method, response.StatusCode)
	}
	envelope := struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code int `json:"code"`
		} `json:"error"`
	}{}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		self.t.Fatal(err)
	}
	if envelope.Error != nil {
		return envelope.Error.Code
	}
	if result != nil {
		if err := json.Unmarshal(envelope.Result, result); err != nil {
			self.t.Fatal(err)
		}
	}
	return 0
}

// Decode incoming transfers from the wallet's reply.
type testCryptoRailTransfers struct {
	In []struct {
		TxId          string `json:"txid"`
		Height        uint64 `json:"height"`
		Timestamp     int64  `json:"timestamp"`
		Amount        uint64 `json:"amount"`
		Confirmations uint64 `json:"confirmations"`
		SubaddrIndex  struct {
			Minor uint32 `json:"minor"`
		} `json:"subaddr_index"`
	} `json:"in"`
	Pool []struct {
		TxId string `json:"txid"`
	} `json:"pool"`
}

// TIER-6's chain, scripted: an issued subaddress paid into the pool, mined with its confirmations counted from the top,
// moved back to the pool by a reorg and mined again at a new height (the rail's second read of one payment), and
// orphaned out of the wallet, which then answers not found; a wrong digest and an address never issued are refused.
func TestFakeCryptoRailScriptsTheChain(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	rail := NewFakeCryptoRail(nil, clock)
	defer rail.Close()
	wallet := &testCryptoRailClient{t: t, rail: rail, rpcUrl: rail.WalletRpcUrl()}
	daemon := &testCryptoRailClient{t: t, rail: rail, rpcUrl: rail.NodeRpcUrl()}

	primary := struct {
		Address string `json:"address"`
	}{}
	wallet.call("get_address", map[string]any{"account_index": 0}, &primary)
	if primary.Address != rail.PrimaryAddress() || len(primary.Address) != 95 || !strings.HasPrefix(primary.Address, "5") {
		t.Fatalf("primary %q", primary.Address)
	}
	created := struct {
		Address      string `json:"address"`
		AddressIndex uint64 `json:"address_index"`
	}{}
	wallet.call("create_address", map[string]any{"account_index": 0, "label": "pool"}, &created)
	if created.AddressIndex != 1 || len(created.Address) != 95 || !strings.HasPrefix(created.Address, "7") {
		t.Fatalf("created %+v", created)
	}
	if code := wallet.call("get_address_index", map[string]any{"address": strings.Repeat("7", 95)}, nil); code != fakeCryptoRailErrorWrongAddress {
		t.Fatalf("an address never issued: %d", code)
	}
	if _, err := rail.Pay(strings.Repeat("7", 95), 5); !errors.Is(err, ErrFakeStoreUnknown) {
		t.Fatalf("paid an address never issued: %v", err)
	}

	txId, err := rail.Pay(created.Address, 41_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	transfers := testCryptoRailTransfers{}
	wallet.call("get_transfers", map[string]any{"in": true, "pool": true, "account_index": 0}, &transfers)
	if len(transfers.Pool) != 1 || transfers.Pool[0].TxId != txId || len(transfers.In) != 0 {
		t.Fatalf("in the pool %+v", transfers)
	}
	rail.Mine(10)
	transfers = testCryptoRailTransfers{}
	wallet.call("get_transfers", map[string]any{"in": true, "pool": true, "account_index": 0, "filter_by_height": true, "min_height": 999}, &transfers)
	if len(transfers.In) != 1 || transfers.In[0].Height != 1000 || transfers.In[0].Confirmations != 10 || transfers.In[0].Amount != 41_000_000_000 ||
		transfers.In[0].SubaddrIndex.Minor != 1 || transfers.In[0].Timestamp != clock.Now().Unix() {
		t.Fatalf("mined %+v", transfers)
	}
	height := struct {
		Height uint64 `json:"height"`
	}{}
	wallet.call("get_height", map[string]any{}, &height)
	info := struct {
		Height uint64 `json:"height"`
	}{}
	daemon.call("get_info", map[string]any{}, &info)
	if height.Height != 1010 || info.Height != 1010 || rail.Height() != 1009 {
		t.Fatalf("heights %d %d %d", height.Height, info.Height, rail.Height())
	}

	// a reorg: back to the pool, then mined again higher, so a scanner reads it a second time
	if err := rail.Reorg(txId); err != nil {
		t.Fatal(err)
	}
	rail.Mine(2)
	transfers = testCryptoRailTransfers{}
	wallet.call("get_transfers", map[string]any{"in": true, "pool": true, "account_index": 0, "filter_by_height": true, "min_height": 1009}, &transfers)
	if len(transfers.In) != 1 || transfers.In[0].Height != 1010 || transfers.In[0].Confirmations != 2 {
		t.Fatalf("mined again %+v", transfers)
	}

	// orphaned at its final depth: gone from the wallet
	rail.Mine(20)
	if err := rail.Orphan(txId); err != nil {
		t.Fatal(err)
	}
	if code := wallet.call("get_transfer_by_txid", map[string]any{"txid": txId, "account_index": 0}, nil); code != fakeCryptoRailErrorWrongTxid {
		t.Fatalf("an orphaned payment: %d", code)
	}
	if code := wallet.call("sweep_all", map[string]any{}, nil); code != fakeCryptoRailErrorNoMethod {
		t.Fatalf("a method not served: %d", code)
	}
	if code := daemon.call("get_transfers", map[string]any{}, nil); code != fakeCryptoRailErrorNoMethod {
		t.Fatalf("the daemon served a wallet method: %d", code)
	}
	if rail.Calls("wallet", "get_transfers") != 3 || rail.Calls("daemon", "get_info") != 1 {
		t.Fatalf("calls %d %d", rail.Calls("wallet", "get_transfers"), rail.Calls("daemon", "get_info"))
	}

	// a wrong password's digest is challenged again
	wrong := NewFakeCryptoRail(&FakeCryptoRailSettings{
		Network: FakeCryptoRailStagenet, User: "synthetic-rail", Password: "another-password", Realm: "monero-rpc",
		StartBlockCount: 1000, Seed: DefaultFakeCryptoRailSettings().Seed, RequestMaxByteCount: 1024 * 1024,
	}, nil)
	defer wrong.Close()
	request, _ := http.NewRequest(http.MethodPost, wrong.WalletRpcUrl(), strings.NewReader(`{"jsonrpc":"2.0","id":"0","method":"get_height"}`))
	request.Header.Set("Authorization", `Digest username="synthetic-rail", realm="monero-rpc", nonce="x", uri="/json_rpc", algorithm=MD5, response="00", qop=auth, nc=00000001, cnonce="c"`)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a wrong digest: %d", response.StatusCode)
	}
}
