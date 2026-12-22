// computetest.FakeBitcoinRail (TIER-6): the coin side of server's Bitcoin invoices, on one loopback server. Coinbase
// makes the deposit addresses, and a node answers the chain, as server's bitcoinWallet reads both:
//
//	Coinbase  GET /v2/accounts/BTC and POST /v2/accounts/{id}/addresses, each under a signed bearer token
//	node      JSON-RPC 2.0 at /: getblockchaininfo, getblockcount, getblockhash [height], getblock [hash, 2] and
//	          getrawtransaction [txid, 2], -5 for a transaction in neither the chain nor the mempool
//
// The test scripts the chain with FakeCryptoRail's verbs: Pay sends satoshis to an address Coinbase made, unmined; Mine
// adds blocks, the first holding what waits; Orphan replaces the payment's block, and those above it, with a chain of the
// same length that never holds it, as a reorg that a double spend wins does. Each payment names its payer, whom Sender
// answers, so a test can look for that address where none belongs.
//
// Every address, hash and id is synthetic and drawn from the seed. An address is a well-formed bech32 one, since server
// refuses any other, of a program no key is known for. Nothing sleeps, and no clock is read but the test's.
//
// Every request it took is kept, and a test's faults act on it, by crypto_rail_rpc.go: the node's under the daemon "node"
// and its method, Coinbase's under "coinbase" and "account" or "address". One without a signed token is refused first and
// is not kept.
//
// Not built: a payment of many outputs, a fee, and another coin's Coinbase account. A request it does not serve is
// answered as the source answers one it does not know, and kept: Unserved and Unscripted read them.
//
// Safe for concurrent use.

package computetest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The node's code for a transaction or a block it does not have.
const fakeBitcoinErrorNotFound = -5

// The two sources, as the rail's requests and faults name them. Identifiers.
const (
	fakeBitcoinDaemonNode     = "node"
	fakeBitcoinDaemonCoinbase = "coinbase"
)

// The bech32 alphabet and version 0's checksum constant (BIP 173).
const (
	fakeBech32Charset  = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	fakeBech32Constant = 1
)

// The fake Bitcoin rail's settings (QD-702).
type FakeBitcoinRailSettings struct {
	// The chain's top height when the rail starts.
	StartHeight uint64
	// What ids, hashes and addresses are drawn from, so a run reproduces: a fixed synthetic string.
	Seed string
	// The most bytes of a request the fake reads.
	RequestMaxByteCount int64
}

// The defaults, the only place one is set.
func DefaultFakeBitcoinRailSettings() *FakeBitcoinRailSettings {
	return &FakeBitcoinRailSettings{StartHeight: 3000, Seed: "computetest fake bitcoin rail", RequestMaxByteCount: 1024 * 1024}
}

type fakeBitcoinPayment struct {
	txId    string
	address string
	sender  string
	sats    uint64
	// The block that holds it, 0 in the mempool.
	height uint64
}

type fakeBitcoinBlock struct {
	hash string
	time int64
}

// The coin side of the Bitcoin rail (see the file header). Safe for concurrent use.
type FakeBitcoinRail struct {
	*FakeCryptoRailRequests
	settings *FakeBitcoinRailSettings
	clock    sidecar.Clock
	server   *httptest.Server

	stateLock sync.Mutex
	// Every block of the chain, the first at height 1.
	blocks    []*fakeBitcoinBlock
	addresses []string
	payments  []*fakeBitcoinPayment
	payCount  int
	forkCount int
}

// A rail on one loopback server, its times read from clock; Close ends it.
func NewFakeBitcoinRail(settings *FakeBitcoinRailSettings, clock sidecar.Clock) *FakeBitcoinRail {
	if settings == nil {
		settings = DefaultFakeBitcoinRailSettings()
	}
	rail := &FakeBitcoinRail{FakeCryptoRailRequests: newFakeCryptoRailRequests(clock), settings: settings, clock: clock}
	for range settings.StartHeight {
		rail.appendBlockWithLock()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/accounts/{account}", rail.serveAccount)
	mux.HandleFunc("POST /v2/accounts/{account}/addresses", rail.serveAddress)
	mux.HandleFunc("POST /{$}", rail.serveRpc)
	mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		rail.keepUnserved(request)
		writer.WriteHeader(http.StatusNotFound)
	})
	rail.server = newFakeStoreServer(mux)
	return rail
}

// Ends the server.
func (self *FakeBitcoinRail) Close() {
	self.server.Close()
}

// The origin of both the node and Coinbase.
func (self *FakeBitcoinRail) Url() string {
	return self.server.URL
}

// The top block's height.
func (self *FakeBitcoinRail) Height() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return uint64(len(self.blocks))
}

// How many times the node was asked method, or Coinbase for an "address".
func (self *FakeBitcoinRail) Calls(method string) int {
	return self.FakeCryptoRailRequests.Calls(fakeBitcoinDaemonNode, method) + self.FakeCryptoRailRequests.Calls(fakeBitcoinDaemonCoinbase, method)
}

// Every request it does not serve: a test asks for none at its end.
func (self *FakeBitcoinRail) Unserved() []string {
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	return slices.Clone(self.unscripted)
}

// Pays sats to address, one Coinbase made, into the mempool: the payment's synthetic txid.
func (self *FakeBitcoinRail) Pay(address string, sats uint64) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.Contains(self.addresses, address) {
		return "", fmt.Errorf("%w: Coinbase made no address %s", ErrFakeStoreUnknown, address)
	}
	if sats == 0 {
		return "", fmt.Errorf("%w: a payment of nothing", ErrFakeStoreState)
	}
	self.payCount += 1
	payment := &fakeBitcoinPayment{
		txId: self.digest(fmt.Sprintf("tx/%d", self.payCount)), address: address,
		sender: self.syntheticAddress(fmt.Sprintf("payer/%d", self.payCount)), sats: sats,
	}
	self.payments = append(self.payments, payment)
	return payment.txId, nil
}

// The address txId was paid from, "" for a payment the rail never took.
func (self *FakeBitcoinRail) Sender(txId string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if payment := self.paymentWithLock(txId); payment != nil {
		return payment.sender
	}
	return ""
}

// Adds count blocks, mining every waiting payment into the first.
func (self *FakeBitcoinRail) Mine(count uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if count == 0 {
		return
	}
	for _, payment := range self.payments {
		if payment.height == 0 {
			payment.height = uint64(len(self.blocks)) + 1
		}
	}
	for range count {
		self.appendBlockWithLock()
	}
}

// Replaces the block txId was mined in, and every one above, with others that never hold it: the payment is in neither
// the chain nor the mempool. Another payment of a replaced block is mined again at its height.
func (self *FakeBitcoinRail) Orphan(txId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	payment := self.paymentWithLock(txId)
	if payment == nil {
		return fmt.Errorf("%w: no payment %s", ErrFakeStoreUnknown, txId)
	}
	if payment.height == 0 {
		return fmt.Errorf("%w: the payment is not mined", ErrFakeStoreState)
	}
	replaced := uint64(len(self.blocks)) - payment.height + 1
	self.blocks = self.blocks[:payment.height-1]
	self.forkCount += 1
	for range replaced {
		self.appendBlockWithLock()
	}
	self.payments = slices.DeleteFunc(self.payments, func(kept *fakeBitcoinPayment) bool { return kept == payment })
	return nil
}

func (self *FakeBitcoinRail) appendBlockWithLock() {
	height := len(self.blocks) + 1
	at := int64(0)
	if self.clock != nil {
		at = self.clock.Now().Unix()
	}
	self.blocks = append(self.blocks, &fakeBitcoinBlock{hash: self.digest(fmt.Sprintf("block/%d/%d", self.forkCount, height)), time: at})
}

func (self *FakeBitcoinRail) paymentWithLock(txId string) *fakeBitcoinPayment {
	index := slices.IndexFunc(self.payments, func(payment *fakeBitcoinPayment) bool { return payment.txId == txId })
	if index < 0 {
		return nil
	}
	return self.payments[index]
}

func (self *FakeBitcoinRail) digest(label string) string {
	sum := sha256.Sum256([]byte(self.settings.Seed + "/" + label))
	return hex.EncodeToString(sum[:])
}

// A version 0 bech32 address on mainnet of the 20 bytes label draws.
func (self *FakeBitcoinRail) syntheticAddress(label string) string {
	const humanPart = "bc"
	program := sha256.Sum256([]byte(self.settings.Seed + "/address/" + label))
	// version 0, then 20 bytes in groups of five bits
	values, held, bits := []byte{0}, uint32(0), 0
	for _, value := range program[:20] {
		held, bits = held<<8|uint32(value), bits+8
		for 5 <= bits {
			bits -= 5
			values = append(values, byte(held>>bits)&31)
		}
	}
	expanded := []byte{}
	for _, letter := range []byte(humanPart) {
		expanded = append(expanded, letter>>5)
	}
	expanded = append(expanded, 0)
	for _, letter := range []byte(humanPart) {
		expanded = append(expanded, letter&31)
	}
	check := fakeBech32Polymod(append(append(expanded, values...), 0, 0, 0, 0, 0, 0)) ^ fakeBech32Constant
	for shift := 25; 0 <= shift; shift -= 5 {
		values = append(values, byte(check>>shift)&31)
	}
	address := strings.Builder{}
	address.WriteString(humanPart + "1")
	for _, value := range values {
		address.WriteByte(fakeBech32Charset[value])
	}
	return address.String()
}

func fakeBech32Polymod(values []byte) uint32 {
	generator := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	checksum := uint32(1)
	for _, value := range values {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ uint32(value)
		for index := range generator {
			if top>>index&1 == 1 {
				checksum ^= generator[index]
			}
		}
	}
	return checksum
}

// Coinbase has no error code of its own for what it does not know, so a request is kept as the node's unknown method is.
func (self *FakeBitcoinRail) keepUnserved(request *http.Request) {
	self.record(fakeBitcoinDaemonCoinbase, request.Method+" "+request.URL.Path, "", fakeCryptoRailErrorNoMethod, "")
}

// Whether the request carries a signed token; one that does not is answered 401.
func (self *FakeBitcoinRail) signed(writer http.ResponseWriter, request *http.Request) bool {
	if token, ok := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer "); ok && strings.Count(token, ".") == 2 {
		return true
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(writer).Encode(map[string]any{"errors": []map[string]string{{"id": "unauthorized", "message": "the request is not signed"}}})
	return false
}

// Does and answers one request of daemon's method, unless an armed fault stops it: answer's own code is kept with the
// request, and write sends what it answered.
func (self *FakeBitcoinRail) answer(writer http.ResponseWriter, daemon string, method string, params string, answer func() (any, int), write func(result any, code int)) {
	fault := self.act(daemon, method)
	if fault == FakeCryptoRailFaultDown {
		self.record(daemon, method, params, 0, fault)
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	result, code := answer()
	self.record(daemon, method, params, code, fault)
	if fault == FakeCryptoRailFaultAnswerLost {
		// the server drops the connection
		panic(http.ErrAbortHandler)
	}
	writer.Header().Set("Content-Type", "application/json")
	write(result, code)
}

// Coinbase answers {"data": ...}.
func (self *FakeBitcoinRail) answerCoinbase(writer http.ResponseWriter, method string, params string, data func() any) {
	self.answer(writer, fakeBitcoinDaemonCoinbase, method, params, func() (any, int) { return data(), 0 }, func(result any, code int) {
		json.NewEncoder(writer).Encode(map[string]any{"data": result})
	})
}

// The account's one wallet, by the currency it is asked for.
func (self *FakeBitcoinRail) serveAccount(writer http.ResponseWriter, request *http.Request) {
	if !self.signed(writer, request) {
		return
	}
	if request.PathValue("account") != "BTC" {
		self.keepUnserved(request)
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	self.answerCoinbase(writer, "account", request.PathValue("account"), func() any {
		return map[string]any{"id": self.accountId(), "type": "wallet", "currency": map[string]string{"code": "BTC"}}
	})
}

func (self *FakeBitcoinRail) accountId() string {
	return "synthetic-account-" + self.digest("account")[:12]
}

func (self *FakeBitcoinRail) serveAddress(writer http.ResponseWriter, request *http.Request) {
	if !self.signed(writer, request) {
		return
	}
	var asked struct {
		Name    string `json:"name"`
		Network string `json:"network"`
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, self.settings.RequestMaxByteCount+1))
	if err != nil || self.settings.RequestMaxByteCount < int64(len(body)) || json.Unmarshal(body, &asked) != nil ||
		request.PathValue("account") != self.accountId() || asked.Name == "" || asked.Network != "bitcoin" {
		self.keepUnserved(request)
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	self.answerCoinbase(writer, "address", string(body), func() any {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		address := self.syntheticAddress(fmt.Sprintf("deposit/%d", len(self.addresses)+1))
		self.addresses = append(self.addresses, address)
		return map[string]any{"id": self.digest(address)[:24], "address": address, "name": asked.Name, "network": asked.Network}
	})
}

func (self *FakeBitcoinRail) serveRpc(writer http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(io.LimitReader(request.Body, self.settings.RequestMaxByteCount+1))
	var call fakeCryptoRailRequest
	if err != nil || self.settings.RequestMaxByteCount < int64(len(body)) || json.Unmarshal(body, &call) != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	params := []json.RawMessage{}
	json.Unmarshal(call.Params, &params)
	self.answer(writer, fakeBitcoinDaemonNode, call.Method, string(call.Params), func() (any, int) {
		return self.answerRpc(call.Method, params)
	}, func(result any, code int) {
		envelope := map[string]any{"jsonrpc": "2.0", "id": call.Id}
		if code == 0 {
			envelope["result"] = result
		} else {
			envelope["error"] = map[string]any{"code": code, "message": "synthetic refusal of " + call.Method}
		}
		json.NewEncoder(writer).Encode(envelope)
	})
}

func (self *FakeBitcoinRail) answerRpc(method string, params []json.RawMessage) (any, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tip := uint64(len(self.blocks))
	switch method {
	case "getblockchaininfo":
		top := self.blocks[tip-1]
		return map[string]any{"chain": "main", "blocks": tip, "headers": tip, "bestblockhash": top.hash, "initialblockdownload": false, "time": top.time}, 0
	case "getblockcount":
		return tip, 0
	case "getblockhash":
		height := uint64(0)
		if len(params) != 1 || json.Unmarshal(params[0], &height) != nil || height == 0 || tip < height {
			return nil, fakeCryptoRailErrorWrongTxid
		}
		return self.blocks[height-1].hash, 0
	case "getblock":
		hash := ""
		if len(params) != 2 || json.Unmarshal(params[0], &hash) != nil || string(params[1]) != "2" {
			return nil, fakeCryptoRailErrorBadRequest
		}
		index := slices.IndexFunc(self.blocks, func(block *fakeBitcoinBlock) bool { return block.hash == hash })
		if index < 0 {
			return nil, fakeBitcoinErrorNotFound
		}
		height, transactions := uint64(index)+1, []any{}
		for _, payment := range self.payments {
			if payment.height == height {
				transactions = append(transactions, self.transactionWithLock(payment))
			}
		}
		block := map[string]any{"hash": hash, "height": height, "time": self.blocks[index].time, "tx": transactions}
		if 0 < index {
			block["previousblockhash"] = self.blocks[index-1].hash
		}
		return block, 0
	case "getrawtransaction":
		txId := ""
		if len(params) != 2 || json.Unmarshal(params[0], &txId) != nil || string(params[1]) != "2" {
			return nil, fakeCryptoRailErrorBadRequest
		}
		payment := self.paymentWithLock(txId)
		if payment == nil {
			return nil, fakeBitcoinErrorNotFound
		}
		transaction := self.transactionWithLock(payment)
		if payment.height != 0 {
			block := self.blocks[payment.height-1]
			transaction["blockhash"], transaction["confirmations"], transaction["blocktime"] = block.hash, tip-payment.height+1, block.time
		}
		return transaction, 0
	}
	return nil, fakeCryptoRailErrorNoMethod
}

// The payment as the node decodes it, its one input's previous output beside it.
func (self *FakeBitcoinRail) transactionWithLock(payment *fakeBitcoinPayment) map[string]any {
	return map[string]any{
		"txid": payment.txId,
		"vin": []any{map[string]any{"txid": self.digest("spent/" + payment.txId), "vout": 0,
			"prevout": map[string]any{"scriptPubKey": map[string]string{"address": payment.sender, "type": "witness_v0_keyhash"}}}},
		"vout": []any{map[string]any{"n": 0, "value": json.Number(fmt.Sprintf("%d.%08d", payment.sats/100_000_000, payment.sats%100_000_000)),
			"scriptPubKey": map[string]string{"address": payment.address, "type": "witness_v0_keyhash"}}},
	}
}
