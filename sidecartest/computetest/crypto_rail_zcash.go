// computetest.FakeZcashRail (TIER-6): the coin side of server's Zcash invoices, beside FakeCryptoRail's Monero: zecd, the
// wallet daemon, and zebrad, the node, each a loopback JSON-RPC 1.0 server behind HTTP basic authentication, as server's
// zcashWallet reads them.
//
//	wallet  z_getaddressforaccount [0, ["sapling","orchard"], index]: a unified address, a new one with no index, and -4
//	        for an index it never issued; z_listtransactions [count, from, null, start height] and gettransaction [txid],
//	        -5 for one that left the chain; getblockchaininfo
//	node    getblockchaininfo: the tip and its estimate
//
// The test scripts the chain with FakeCryptoRail's verbs: Pay sends zatoshi to an issued address, unmined; Mine adds
// blocks, mining what waits into the first; Reorg moves a mined payment back, so the next Mine mines it again and the
// scanner reads it twice; Orphan drops it from the chain and the wallet. Server credits Zcash at its credit depth, ten
// blocks in production, so Mine that many.
//
// An unmined note's pool reads "orchard" and a mined one's "ironwood", as zecd labels them. Every address and id is
// synthetic, drawn from the seed; nothing sleeps.
//
// Not built: transparent and Sapling payments, an expired one, and a sender. A method it does not serve answers -32601
// and is kept (crypto_rail_rpc.go).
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
	"sync"

	"github.com/urnetwork/sidecar"
)

// zecd's error codes the fake answers: identifiers.
const (
	fakeZcashErrorWallet   = -4
	fakeZcashErrorNotFound = -5
)

// The fake Zcash rail's settings (QD-702).
type FakeZcashRailSettings struct {
	// The network its addresses are of, as server's crypto_pay.yml names it: testnet, or mainnet.
	Network string
	// The basic credentials both daemons take: synthetic, test only.
	User     string
	Password string
	// The chain's top height when the rail starts.
	StartHeight uint64
	// What ids and addresses are drawn from, so a run reproduces: a fixed synthetic string.
	Seed string
	// The most bytes of a request the fake reads.
	RequestMaxByteCount int64
}

// The defaults, the only place one is set.
func DefaultFakeZcashRailSettings() *FakeZcashRailSettings {
	return &FakeZcashRailSettings{
		Network:             FakeCryptoRailTestnet,
		User:                "synthetic-zcash-rail",
		Password:            "synthetic-zcash-rail-password-test-only",
		StartHeight:         2000,
		Seed:                "computetest fake zcash rail",
		RequestMaxByteCount: 1024 * 1024,
	}
}

type fakeZcashAddress struct {
	address string
	// what zecd's own choice skips to: never contiguous
	index uint64
}

type fakeZcashTransfer struct {
	txId      string
	to        *fakeZcashAddress
	zatoshi   uint64
	height    uint64
	seen      int64
	blockTime int64
}

// The coin side of the Zcash rail (see the file header). Safe for concurrent use.
type FakeZcashRail struct {
	// Every request it took, and the faults armed on them (crypto_rail_rpc.go).
	*FakeCryptoRailRequests

	settings *FakeZcashRailSettings
	clock    sidecar.Clock
	wallet   *httptest.Server
	node     *httptest.Server

	stateLock sync.Mutex
	height    uint64
	addresses []*fakeZcashAddress
	transfers []*fakeZcashTransfer
	payCount  int
}

// A rail on two loopback servers, its times read from clock; Close ends them.
func NewFakeZcashRail(settings *FakeZcashRailSettings, clock sidecar.Clock) *FakeZcashRail {
	if settings == nil {
		settings = DefaultFakeZcashRailSettings()
	}
	rail := &FakeZcashRail{FakeCryptoRailRequests: newFakeCryptoRailRequests(clock), settings: settings, clock: clock, height: settings.StartHeight}
	serve := func(daemon string) *httptest.Server {
		return newFakeStoreServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			rail.serve(writer, request, daemon)
		}))
	}
	rail.wallet, rail.node = serve("wallet"), serve("node")
	return rail
}

// Ends both servers.
func (self *FakeZcashRail) Close() {
	self.wallet.Close()
	self.node.Close()
}

// zecd's url, as server's wallet_rpc_url takes it.
func (self *FakeZcashRail) WalletRpcUrl() string {
	return self.wallet.URL
}

// zebrad's url, as server's node_rpc_url takes it.
func (self *FakeZcashRail) NodeRpcUrl() string {
	return self.node.URL
}

// The settings it runs with.
func (self *FakeZcashRail) Settings() *FakeZcashRailSettings {
	return self.settings
}

// server's vault resource zcash.yml, naming this rail's daemons.
func (self *FakeZcashRail) VaultYaml() string {
	return fakeCryptoRailVaultYaml("zcash", [][2]string{
		{"wallet_rpc_url", self.WalletRpcUrl()}, {"wallet_rpc_user", self.settings.User}, {"wallet_rpc_password", self.settings.Password},
		{"node_rpc_url", self.NodeRpcUrl()}, {"node_rpc_user", self.settings.User}, {"node_rpc_password", self.settings.Password}})
}

// The top block's height.
func (self *FakeZcashRail) Height() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.height
}

// Pays zatoshi to address, one the wallet issued, unmined: the payment's synthetic txid.
func (self *FakeZcashRail) Pay(address string, zatoshi uint64) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	i := slices.IndexFunc(self.addresses, func(issued *fakeZcashAddress) bool { return issued.address == address })
	if i < 0 {
		return "", fmt.Errorf("%w: the wallet issued no address %s", ErrFakeStoreUnknown, address)
	}
	if zatoshi == 0 {
		return "", fmt.Errorf("%w: a payment of nothing", ErrFakeStoreState)
	}
	self.payCount += 1
	transfer := &fakeZcashTransfer{txId: self.digest(fmt.Sprintf("tx/%d", self.payCount)), to: self.addresses[i], zatoshi: zatoshi, seen: self.now()}
	self.transfers = append(self.transfers, transfer)
	return transfer.txId, nil
}

// Adds count blocks, mining every waiting payment into the first.
func (self *FakeZcashRail) Mine(count uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if count == 0 {
		return
	}
	for _, transfer := range self.transfers {
		if transfer.height == 0 {
			transfer.height, transfer.blockTime = self.height+1, self.now()
		}
	}
	self.height += count
}

// Moves txId's mined payment back to the unmined, as a reorg that drops its block does.
func (self *FakeZcashRail) Reorg(txId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfer := self.transferWithLock(txId)
	if transfer == nil {
		return fmt.Errorf("%w: no payment %s", ErrFakeStoreUnknown, txId)
	}
	if transfer.height == 0 {
		return fmt.Errorf("%w: the payment is not mined", ErrFakeStoreState)
	}
	transfer.height, transfer.blockTime = 0, 0
	return nil
}

// Drops txId from the chain and the wallet, as a reorg that never mines it again does.
func (self *FakeZcashRail) Orphan(txId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	transfer := self.transferWithLock(txId)
	if transfer == nil {
		return fmt.Errorf("%w: no payment %s", ErrFakeStoreUnknown, txId)
	}
	self.transfers = slices.DeleteFunc(self.transfers, func(kept *fakeZcashTransfer) bool { return kept == transfer })
	return nil
}

func (self *FakeZcashRail) transferWithLock(txId string) *fakeZcashTransfer {
	for _, transfer := range self.transfers {
		if transfer.txId == txId {
			return transfer
		}
	}
	return nil
}

func (self *FakeZcashRail) now() int64 {
	if self.clock == nil {
		return 0
	}
	return self.clock.Now().Unix()
}

func (self *FakeZcashRail) digest(label string) string {
	sum := sha256.Sum256([]byte(self.settings.Seed + "/" + label))
	return hex.EncodeToString(sum[:])
}

// getblockchaininfo's chain, and a unified address's prefix, on the network.
func (self *FakeZcashRail) chain() (name string, prefix string) {
	if self.settings.Network == FakeCryptoRailMainnet {
		return "main", "u1"
	}
	return "test", "utest1"
}

func (self *FakeZcashRail) serve(writer http.ResponseWriter, request *http.Request, daemon string) {
	if user, password, ok := request.BasicAuth(); !ok || user != self.settings.User || password != self.settings.Password {
		writer.Header().Set("WWW-Authenticate", `Basic realm="jsonrpc"`)
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, self.settings.RequestMaxByteCount+1))
	var call fakeCryptoRailRequest
	if err != nil || self.settings.RequestMaxByteCount < int64(len(body)) || json.Unmarshal(body, &call) != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	fault := self.act(daemon, call.Method)
	if fault == FakeCryptoRailFaultDown {
		self.record(daemon, call.Method, string(call.Params), 0, fault)
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	params := []json.RawMessage{}
	json.Unmarshal(call.Params, &params)
	result, code, message := self.answerCall(daemon, call.Method, params)
	self.record(daemon, call.Method, string(call.Params), code, fault)
	if fault == FakeCryptoRailFaultAnswerLost {
		// the server drops the connection
		panic(http.ErrAbortHandler)
	}
	envelope := map[string]any{"result": result, "error": nil, "id": call.Id}
	writer.Header().Set("Content-Type", "application/json")
	if code != 0 {
		envelope["error"] = map[string]any{"code": code, "message": message}
		// zecd answers an error with a status of its own, zebrad's being the same envelope
		status := http.StatusInternalServerError
		if code == fakeCryptoRailErrorNoMethod {
			status = http.StatusNotFound
		}
		writer.WriteHeader(status)
	}
	json.NewEncoder(writer).Encode(envelope)
}

func (self *FakeZcashRail) answerCall(daemon string, method string, params []json.RawMessage) (any, int, string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	chain, prefix := self.chain()
	switch daemon + "/" + method {
	case "wallet/z_getaddressforaccount":
		if len(params) < 2 {
			return nil, fakeCryptoRailErrorBadRequest, "account and receiver types"
		}
		var issued *fakeZcashAddress
		if len(params) == 2 {
			position := len(self.addresses) + 1
			// letters and digits only, as a unified address is; never a real one, which has a checksum
			issued = &fakeZcashAddress{index: uint64(position)*7 + 100,
				address: prefix + self.digest(fmt.Sprintf("address/%d/a", position)) + self.digest(fmt.Sprintf("address/%d/b", position))}
			self.addresses = append(self.addresses, issued)
		} else {
			for _, known := range self.addresses {
				if string(params[2]) == fmt.Sprint(known.index) {
					issued = known
				}
			}
		}
		if issued == nil {
			return nil, fakeZcashErrorWallet, "no address at that diversifier index"
		}
		return map[string]any{"account": 0, "diversifier_index": issued.index, "receiver_types": []string{"sapling", "orchard"}, "address": issued.address}, 0, ""
	case "wallet/z_listtransactions":
		count, from, start := 0, 0, uint64(0)
		if len(params) != 4 || json.Unmarshal(params[0], &count) != nil || json.Unmarshal(params[1], &from) != nil || json.Unmarshal(params[3], &start) != nil || count <= 0 || from < 0 {
			return nil, fakeCryptoRailErrorBadRequest, "count, from, watch only and start height"
		}
		entries := []any{}
		for _, transfer := range self.transfers {
			if transfer.height == 0 || start <= transfer.height {
				entries = append(entries, self.entryWithLock(transfer))
			}
		}
		from = min(from, len(entries))
		return entries[from:min(from+count, len(entries))], 0, ""
	case "wallet/gettransaction":
		txId := ""
		if len(params) != 1 || json.Unmarshal(params[0], &txId) != nil {
			return nil, fakeCryptoRailErrorBadRequest, "a txid"
		}
		transfer := self.transferWithLock(txId)
		if transfer == nil {
			return nil, fakeZcashErrorNotFound, "Invalid or non-wallet transaction id"
		}
		entry := self.entryWithLock(transfer)
		entry["details"] = []any{map[string]any{"address": transfer.to.address, "category": "receive", "vout": 0, "pool": entry["pool"],
			"amount": json.Number(fmt.Sprintf("%d.%08d", transfer.zatoshi/100_000_000, transfer.zatoshi%100_000_000)), "diversifier_index": transfer.to.index}}
		return entry, 0, ""
	case "wallet/getblockchaininfo":
		return map[string]any{"chain": chain, "blocks": self.height, "headers": self.height}, 0, ""
	case "node/getblockchaininfo":
		return map[string]any{"chain": chain, "blocks": self.height, "estimatedheight": self.height}, 0, ""
	}
	return nil, fakeCryptoRailErrorNoMethod, "Method not found: " + method
}

// One payment as z_listtransactions lists it.
func (self *FakeZcashRail) entryWithLock(transfer *fakeZcashTransfer) map[string]any {
	entry := map[string]any{"txid": transfer.txId, "status": "unmined", "confirmations": 0, "time": transfer.seen, "pool": "orchard",
		"diversifier_index": transfer.to.index, "category": "receive", "amountZat": transfer.zatoshi, "address": transfer.to.address, "outindex": 0}
	if transfer.height != 0 {
		entry["status"], entry["pool"] = "mined", "ironwood"
		entry["confirmations"] = self.height - transfer.height + 1
		entry["blockheight"], entry["blocktime"] = transfer.height, transfer.blockTime
	}
	return entry
}
