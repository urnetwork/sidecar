// computetest.FakeCryptoRail (DESIGN-SECOND-PASS.md entry 23 §48.8, D-TIER-14, TIER-6 and PAY-1; INTEGRATION-SECOND-PASS.md
// section 4's "a fake crypto rail (new) that credits an invoice, credits it twice and orphans one at its final depth"):
// the coin side of server's crypto invoice rail, which POST /pay/crypto/intent's compute_credits invoices are paid
// through. The invoice route, its item and quantity, the scanner, the reconciler and the credit are server's own
// (server/controller/crypto_pay_compute.go); this fake is the outside party they read: Monero's monero-wallet-rpc and
// monerod, each a loopback JSON-RPC 2.0 server behind HTTP digest authentication (MD5, qop=auth), as server's
// cryptoRpcClient speaks to them.
//
//	wallet  create_address, store, get_address, get_address_index (-2 for an address it never issued),
//	        set_subaddress_lookahead, get_transfers (in and pool, filtered by height), get_transfer_by_txid (-8
//	        "Transaction not found." for one that left the chain), get_height (the block count)
//	daemon  get_info: the chain's block count, synced
//
// The test scripts the chain: Pay sends an amount to an issued subaddress, into the pool; Mine adds blocks, mining the
// pool into the first; Reorg moves a mined payment back to the pool, so the next Mine mines it again at a new height
// and the rail's scanner reads it a second time, the rail's second credit of one invoice; Orphan drops a payment from
// the chain and the wallet, as a reorg that never mines it again does, so a reconciler at its final depth finds it gone.
// Every id and address is synthetic and drawn from the seed; nothing sleeps, and no clock is read but the test's: a
// payment's timestamp is the injected clock's when it entered the pool, and its block's when mined.
//
// Every request it took, those it does not serve and the faults a test arms are crypto_rail_rpc.go's. Zcash's daemons are
// FakeZcashRail's (crypto_rail_zcash.go), Bitcoin's node and Coinbase FakeBitcoinRail's (crypto_rail_bitcoin.go), a USDC
// payment's delivery and the coins' prices crypto_rail_usdc.go's and crypto_rail_rates.go's.
//
// Not built: ETH, TAO and SOL, whose chain sources server's vault takes over https alone; the pool's double spend's
// flag, time-locked outputs, and the wallet's own restore and rescan. A request for a method it does not serve
// answers JSON-RPC's -32601, never a default answer. A credited Bitcoin payment is never taken back (server's
// cryptoWalletKeepsCredits), so an orphan that reverses a lot is Monero's or Zcash's.
//
// Safe for concurrent use.

package computetest

import (
	"crypto/md5"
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

// The networks the fake's addresses are of, as server's crypto_pay.yml names them: identifiers.
const (
	FakeCryptoRailMainnet  = "mainnet"
	FakeCryptoRailStagenet = "stagenet"
	FakeCryptoRailTestnet  = "testnet"
)

// monero-wallet-rpc's error codes the fake answers: identifiers, as wallet_rpc_server_error_codes.h numbers them.
const (
	fakeCryptoRailErrorWrongAddress = -2
	fakeCryptoRailErrorWrongTxid    = -8
	fakeCryptoRailErrorNoMethod     = -32601
	fakeCryptoRailErrorBadRequest   = -32700
)

// The fake rail's settings (QD-702).
type FakeCryptoRailSettings struct {
	// The Monero network its addresses are of: stagenet, as a test stack's crypto_pay.yml names it.
	Network string
	// The digest credentials both daemons take: synthetic, test only.
	User     string
	Password string
	Realm    string
	// The chain's height when the rail starts, as a block count: 1000.
	StartBlockCount uint64
	// What ids and addresses are drawn from, so a run reproduces: a fixed synthetic string.
	Seed string
	// The most bytes of a request the fake reads: 1 MiB.
	RequestMaxByteCount int64
}

// The defaults, the only place one is set.
func DefaultFakeCryptoRailSettings() *FakeCryptoRailSettings {
	return &FakeCryptoRailSettings{
		Network:             FakeCryptoRailStagenet,
		User:                "synthetic-rail",
		Password:            "synthetic-rail-password-test-only",
		Realm:               "monero-rpc",
		StartBlockCount:     1000,
		Seed:                "computetest fake crypto rail",
		RequestMaxByteCount: 1024 * 1024,
	}
}

// One payment to the wallet.
type fakeCryptoTransfer struct {
	txId   string
	minor  uint32
	amount uint64
	// the block it was mined in, 0 while in the pool
	height uint64
	// Unix seconds: when it entered the pool, then its block's time; 0 with no clock
	timestamp uint64
}

// The coin side of the rail (see the file header). Safe for concurrent use.
type FakeCryptoRail struct {
	// Every request it took, and the faults armed on them (crypto_rail_rpc.go).
	*FakeCryptoRailRequests

	settings *FakeCryptoRailSettings
	clock    sidecar.Clock
	wallet   *httptest.Server
	daemon   *httptest.Server

	stateLock sync.Mutex
	// the block count: the top block is blockCount - 1
	blockCount uint64
	// each issued subaddress by its minor index; 0 is the primary address
	addresses []string
	transfers []*fakeCryptoTransfer
	payCount  int
	// the digest nonce each server challenges with
	nonce string
}

// A rail on two loopback servers, its timestamps read from clock (nil leaves them out); Close ends them.
func NewFakeCryptoRail(settings *FakeCryptoRailSettings, clock sidecar.Clock) *FakeCryptoRail {
	if settings == nil {
		settings = DefaultFakeCryptoRailSettings()
	}
	nonce := sha256.Sum256([]byte(settings.Seed + "/nonce"))
	rail := &FakeCryptoRail{
		FakeCryptoRailRequests: newFakeCryptoRailRequests(clock),
		settings:               settings,
		clock:                  clock,
		blockCount:             settings.StartBlockCount,
		nonce:                  hex.EncodeToString(nonce[:16]),
	}
	rail.addresses = []string{rail.syntheticAddress(fakeCryptoRailPrimaryPrefix(settings.Network), 0)}
	rail.wallet = newFakeStoreServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		rail.serve(writer, request, "wallet")
	}))
	rail.daemon = newFakeStoreServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		rail.serve(writer, request, "daemon")
	}))
	return rail
}

// Ends both servers.
func (self *FakeCryptoRail) Close() {
	self.wallet.Close()
	self.daemon.Close()
}

// monero-wallet-rpc's url, its JSON-RPC path included, as server's wallet_rpc_url takes it.
func (self *FakeCryptoRail) WalletRpcUrl() string {
	return self.wallet.URL + "/json_rpc"
}

// monerod's url, as server's node_rpc_url takes it.
func (self *FakeCryptoRail) NodeRpcUrl() string {
	return self.daemon.URL + "/json_rpc"
}

// The wallet's primary address, as server's monero.yml names it.
func (self *FakeCryptoRail) PrimaryAddress() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.addresses[0]
}

// The settings it runs with.
func (self *FakeCryptoRail) Settings() *FakeCryptoRailSettings {
	return self.settings
}

// The top block's height, the wallet's height as server reads it.
func (self *FakeCryptoRail) Height() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.blockCount - 1
}

// server's vault resource monero.yml, naming this rail's daemons and wallet.
func (self *FakeCryptoRail) VaultYaml() string {
	return fakeCryptoRailVaultYaml("monero", [][2]string{
		{"wallet_rpc_url", self.WalletRpcUrl()}, {"wallet_rpc_user", self.settings.User}, {"wallet_rpc_password", self.settings.Password},
		{"primary_address", self.PrimaryAddress()}, {"wallet_password", "synthetic-wallet-file-password-test-only"},
		{"daemon_rpc_url", self.NodeRpcUrl()}, {"daemon_rpc_user", self.settings.User}, {"daemon_rpc_password", self.settings.Password}})
}

// A vault resource of one section, its values quoted.
func fakeCryptoRailVaultYaml(section string, values [][2]string) string {
	yaml := section + ":\n"
	for _, value := range values {
		yaml += fmt.Sprintf("  %s: %q\n", value[0], value[1])
	}
	return yaml
}

// Pays atomic to address, an issued subaddress, into the pool: the payment's synthetic txid.
func (self *FakeCryptoRail) Pay(address string, atomic uint64) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	minor := slices.Index(self.addresses, address)
	if minor <= 0 {
		return "", fmt.Errorf("%w: the wallet issued no subaddress %s", ErrFakeStoreUnknown, address)
	}
	if atomic == 0 {
		return "", fmt.Errorf("%w: a payment of nothing", ErrFakeStoreState)
	}
	self.payCount += 1
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/tx/%d", self.settings.Seed, self.payCount)))
	txId := hex.EncodeToString(sum[:])
	self.transfers = append(self.transfers, &fakeCryptoTransfer{txId: txId, minor: uint32(minor), amount: atomic, timestamp: self.nowLocked()})
	return txId, nil
}

// Adds count blocks, mining every payment in the pool into the first.
func (self *FakeCryptoRail) Mine(count uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if count == 0 {
		return
	}
	first := self.blockCount
	for _, transfer := range self.transfers {
		if transfer.height == 0 {
			transfer.height = first
			transfer.timestamp = self.nowLocked()
		}
	}
	self.blockCount += count
}

// The clock's Unix seconds, 0 with no clock.
func (self *FakeCryptoRail) nowLocked() uint64 {
	if self.clock == nil {
		return 0
	}
	return uint64(self.clock.Now().Unix())
}

// Moves txId's mined payment back to the pool, as a reorg that drops its block does: the next Mine mines it again at a
// new height, and the scanner reads it again.
func (self *FakeCryptoRail) Reorg(txId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfer := self.transferLocked(txId)
	if transfer == nil {
		return fmt.Errorf("%w: no payment %s", ErrFakeStoreUnknown, txId)
	}
	if transfer.height == 0 {
		return fmt.Errorf("%w: the payment is in the pool", ErrFakeStoreState)
	}
	transfer.height = 0
	return nil
}

// Drops txId from the chain and the wallet, as a reorg that never mines it again does: get_transfers no longer lists it
// and get_transfer_by_txid answers not found.
func (self *FakeCryptoRail) Orphan(txId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, transfer := range self.transfers {
		if transfer.txId == txId {
			self.transfers = slices.Delete(self.transfers, i, i+1)
			return nil
		}
	}
	return fmt.Errorf("%w: no payment %s", ErrFakeStoreUnknown, txId)
}

// Find a transfer by transaction ID while the caller holds stateLock.
func (self *FakeCryptoRail) transferLocked(txId string) *fakeCryptoTransfer {
	for _, transfer := range self.transfers {
		if transfer.txId == txId {
			return transfer
		}
	}
	return nil
}

// A primary address's first character on the network: 4 on mainnet, 5 on stagenet, 9 on testnet.
func fakeCryptoRailPrimaryPrefix(network string) string {
	switch network {
	case FakeCryptoRailStagenet:
		return "5"
	case FakeCryptoRailTestnet:
		return "9"
	}
	return "4"
}

// A subaddress's first character on the network: 8 on mainnet, 7 on stagenet, B on testnet.
func fakeCryptoRailSubaddressPrefix(network string) string {
	switch network {
	case FakeCryptoRailStagenet:
		return "7"
	case FakeCryptoRailTestnet:
		return "B"
	}
	return "8"
}

// A synthetic 95-character address under prefix, drawn from the seed and index: letters and digits only, never a real
// Monero address.
func (self *FakeCryptoRail) syntheticAddress(prefix string, index int) string {
	first := sha256.Sum256([]byte(fmt.Sprintf("%s/address/%d/a", self.settings.Seed, index)))
	second := sha256.Sum256([]byte(fmt.Sprintf("%s/address/%d/b", self.settings.Seed, index)))
	return (prefix + hex.EncodeToString(first[:]) + hex.EncodeToString(second[:]))[:95]
}

// The JSON-RPC envelope a request carries.
type fakeCryptoRailRequest struct {
	Id     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// One transfer as monero-wallet-rpc answers it.
type fakeCryptoRailTransfer struct {
	TxId            string                `json:"txid"`
	Height          uint64                `json:"height"`
	Timestamp       uint64                `json:"timestamp"`
	Amount          uint64                `json:"amount"`
	Type            string                `json:"type"`
	UnlockTime      uint64                `json:"unlock_time"`
	SubaddrIndex    fakeCryptoRailSubaddr `json:"subaddr_index"`
	Address         string                `json:"address"`
	DoubleSpendSeen bool                  `json:"double_spend_seen"`
	Confirmations   uint64                `json:"confirmations"`
}

// Identify a wallet subaddress by its account and address indices.
type fakeCryptoRailSubaddr struct {
	Major uint32 `json:"major"`
	Minor uint32 `json:"minor"`
}

// Serves one request to daemon: the digest first, then the method.
func (self *FakeCryptoRail) serve(writer http.ResponseWriter, request *http.Request, daemon string) {
	if request.Method != http.MethodPost || request.URL.Path != "/json_rpc" {
		http.NotFound(writer, request)
		return
	}
	if !self.authorized(request) {
		writer.Header().Add("WWW-Authenticate", fmt.Sprintf(`Digest qop="auth",algorithm=MD5,realm="%s",nonce="%s",stale=false`, self.settings.Realm, self.nonce))
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, self.settings.RequestMaxByteCount+1))
	var call fakeCryptoRailRequest
	if err != nil || self.settings.RequestMaxByteCount < int64(len(body)) || json.Unmarshal(body, &call) != nil {
		self.answer(writer, call.Id, nil, fakeCryptoRailErrorBadRequest, "Parse error")
		return
	}
	fault := self.act(daemon, call.Method)
	if fault == FakeCryptoRailFaultDown {
		self.record(daemon, call.Method, string(call.Params), 0, fault)
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var result any
	code := 0
	message := ""
	switch daemon + "/" + call.Method {
	case "wallet/create_address":
		result, code, message = self.createAddress(call.Params)
	case "wallet/store", "wallet/set_subaddress_lookahead":
		result = map[string]any{}
	case "wallet/get_address":
		result = map[string]any{"address": self.PrimaryAddress()}
	case "wallet/get_address_index":
		result, code, message = self.addressIndex(call.Params)
	case "wallet/get_transfers":
		result, code, message = self.getTransfers(call.Params)
	case "wallet/get_transfer_by_txid":
		result, code, message = self.transferByTxId(call.Params)
	case "wallet/get_height":
		self.stateLock.Lock()
		result = map[string]any{"height": self.blockCount}
		self.stateLock.Unlock()
	case "daemon/get_info":
		self.stateLock.Lock()
		result = map[string]any{"height": self.blockCount, "target_height": 0, "status": "OK", "synchronized": true}
		self.stateLock.Unlock()
	default:
		code, message = fakeCryptoRailErrorNoMethod, "Method not found"
	}
	self.record(daemon, call.Method, string(call.Params), code, fault)
	if fault == FakeCryptoRailFaultAnswerLost {
		// the server drops the connection
		panic(http.ErrAbortHandler)
	}
	self.answer(writer, call.Id, result, code, message)
}

// Writes the envelope: the result, or the error with a 200, as monero-wallet-rpc answers both.
func (self *FakeCryptoRail) answer(writer http.ResponseWriter, id json.RawMessage, result any, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage(`"0"`)
	}
	envelope := map[string]any{"jsonrpc": "2.0", "id": id}
	if code != 0 {
		envelope["error"] = map[string]any{"code": code, "message": message}
	} else {
		envelope["result"] = result
	}
	writer.Header().Set("Content-Type", "application/json")
	json.NewEncoder(writer).Encode(envelope)
}

// Whether request carries a digest the credentials answer under the current nonce.
func (self *FakeCryptoRail) authorized(request *http.Request) bool {
	header := strings.TrimSpace(request.Header.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "digest ") {
		return false
	}
	fields := map[string]string{}
	for _, part := range fakeCryptoRailDigestParams(header[7:]) {
		key, value, ok := strings.Cut(part, "=")
		if ok {
			fields[strings.ToLower(strings.TrimSpace(key))] = strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	if fields["username"] != self.settings.User || fields["realm"] != self.settings.Realm || fields["nonce"] != self.nonce ||
		fields["uri"] != request.URL.RequestURI() || fields["qop"] != "auth" {
		return false
	}
	md5Hex := func(value string) string {
		sum := md5.Sum([]byte(value))
		return hex.EncodeToString(sum[:])
	}
	ha1 := md5Hex(self.settings.User + ":" + self.settings.Realm + ":" + self.settings.Password)
	ha2 := md5Hex(request.Method + ":" + fields["uri"])
	return fields["response"] == md5Hex(ha1+":"+self.nonce+":"+fields["nc"]+":"+fields["cnonce"]+":auth:"+ha2)
}

// Splits a digest header's parameters on the commas outside quotes.
func fakeCryptoRailDigestParams(text string) []string {
	parts := []string{}
	quoted := false
	start := 0
	for i, r := range text {
		switch r {
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				parts = append(parts, text[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, text[start:])
}

// create_address: the next subaddress of account 0, or count of them.
func (self *FakeCryptoRail) createAddress(params json.RawMessage) (any, int, string) {
	var args struct {
		AccountIndex uint32 `json:"account_index"`
		Count        uint32 `json:"count"`
	}
	if json.Unmarshal(params, &args) != nil || args.AccountIndex != 0 {
		return nil, fakeCryptoRailErrorBadRequest, "account_index 0 only"
	}
	count := max(args.Count, 1)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	addresses := []string{}
	indices := []uint64{}
	for range count {
		index := len(self.addresses)
		address := self.syntheticAddress(fakeCryptoRailSubaddressPrefix(self.settings.Network), index)
		self.addresses = append(self.addresses, address)
		addresses = append(addresses, address)
		indices = append(indices, uint64(index))
	}
	return map[string]any{
		"address": addresses[0], "address_index": indices[0], "addresses": addresses, "address_indices": indices,
	}, 0, ""
}

// get_address_index: where the wallet places an address, or -2 for one it never issued.
func (self *FakeCryptoRail) addressIndex(params json.RawMessage) (any, int, string) {
	var args struct {
		Address string `json:"address"`
	}
	if json.Unmarshal(params, &args) != nil {
		return nil, fakeCryptoRailErrorBadRequest, "no address"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := slices.Index(self.addresses, args.Address)
	if index < 0 {
		return nil, fakeCryptoRailErrorWrongAddress, "Address doesn't belong to the wallet"
	}
	return map[string]any{"index": fakeCryptoRailSubaddr{Major: 0, Minor: uint32(index)}}, 0, ""
}

// A transfer as monero-wallet-rpc lists it, under the lock.
func (self *FakeCryptoRail) renderLocked(transfer *fakeCryptoTransfer) *fakeCryptoRailTransfer {
	rendered := &fakeCryptoRailTransfer{
		TxId:         transfer.txId,
		Height:       transfer.height,
		Timestamp:    transfer.timestamp,
		Amount:       transfer.amount,
		Type:         "in",
		SubaddrIndex: fakeCryptoRailSubaddr{Major: 0, Minor: transfer.minor},
		Address:      self.addresses[transfer.minor],
	}
	if transfer.height == 0 {
		rendered.Type = "pool"
	} else {
		rendered.Confirmations = self.blockCount - transfer.height
	}
	return rendered
}

// get_transfers: account 0's incoming transfers, mined above min_height where filtered, and the pool's.
func (self *FakeCryptoRail) getTransfers(params json.RawMessage) (any, int, string) {
	var args struct {
		In             bool   `json:"in"`
		Pool           bool   `json:"pool"`
		AccountIndex   uint32 `json:"account_index"`
		FilterByHeight bool   `json:"filter_by_height"`
		MinHeight      uint64 `json:"min_height"`
	}
	if json.Unmarshal(params, &args) != nil || args.AccountIndex != 0 {
		return nil, fakeCryptoRailErrorBadRequest, "account_index 0 only"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	in := []*fakeCryptoRailTransfer{}
	pool := []*fakeCryptoRailTransfer{}
	for _, transfer := range self.transfers {
		switch {
		case transfer.height == 0 && args.Pool:
			pool = append(pool, self.renderLocked(transfer))
		case transfer.height != 0 && args.In && (!args.FilterByHeight || args.MinHeight < transfer.height):
			in = append(in, self.renderLocked(transfer))
		}
	}
	result := map[string]any{}
	// monero-wallet-rpc leaves an empty list out
	if 0 < len(in) {
		result["in"] = in
	}
	if 0 < len(pool) {
		result["pool"] = pool
	}
	return result, 0, ""
}

// get_transfer_by_txid: one transaction's incoming transfer, or -8 for one the wallet does not hold.
func (self *FakeCryptoRail) transferByTxId(params json.RawMessage) (any, int, string) {
	var args struct {
		TxId string `json:"txid"`
	}
	if json.Unmarshal(params, &args) != nil || len(args.TxId) != 64 {
		return nil, fakeCryptoRailErrorWrongTxid, "TX ID has invalid format"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfer := self.transferLocked(strings.ToLower(args.TxId))
	if transfer == nil {
		return nil, fakeCryptoRailErrorWrongTxid, "Transaction not found."
	}
	rendered := self.renderLocked(transfer)
	return map[string]any{"transfer": rendered, "transfers": []*fakeCryptoRailTransfer{rendered}}, 0, ""
}
