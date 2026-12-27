// One Base JSON-RPC source (DESIGN-COMPUTE §21.5's Base read twice, Appendix D's §4.5 row; SRCH-M13-04): a minimal
// client of the signer's own over Ethereum's documented JSON-RPC, no Ethereum library, for the few calls the signer
// makes: eth_getBlockByNumber (finalized, latest or a number), eth_getLogs (by block hash, or a block range, an address
// and topics), eth_getTransactionByHash (a settlement's sender), and eth_getCode, eth_getTransactionCount,
// eth_getBalance and eth_call's balanceOf for the payee screen's freshness (SRCH-M13-05).
//
// Every answer is held to its format before anything reads it: the whole answer within BaseAnswerMaxByteCount and
// read within BaseCallTimeout, a JSON-RPC 2.0 object whose id is the call's, a quantity as 0x and hex digits with no
// leading zero, within 64 bits where it is a block number, a time or a count and within 256 bits where it is a
// balance, every hash 32 bytes, every address 20 and every topic 32, a log's data within 64 KiB, and a block's logs at
// most BaseLogMaxCount, else the call fails and the caller reads the block again. A log a reorg removed is refused.
//
// The source's URL holds its key (Coinbase's CDP Node and Alchemy put it in the path), so no error, log line or metric
// carries the URL or a byte of an answer: only the source's name, the method and what failed. Safe for concurrent use.

package searchsigner

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/urnetwork/sidecar"
)

// JSON-RPC's version and the methods the signer calls: identifiers of the format.
const (
	searchBaseJsonRpcVersion = "2.0"
	searchBaseGetBlock       = "eth_getBlockByNumber"
	searchBaseGetLogs        = "eth_getLogs"
	searchBaseGetTransaction = "eth_getTransactionByHash"
	searchBaseGetCode        = "eth_getCode"
	searchBaseGetNonceCount  = "eth_getTransactionCount"
	searchBaseGetBalance     = "eth_getBalance"
	searchBaseCall           = "eth_call"
)

// ERC-20's balanceOf(address) selector: the first 4 bytes of its signature's Keccak-256, a constant of the format.
var searchBaseBalanceOfSelector = []byte{0x70, 0xa0, 0x82, 0x31}

var (
	// A source that did not answer as JSON-RPC does: unreachable, another status, an answer past its bound or not of
	// its format, or a JSON-RPC error. Never carries the source's URL or a byte of its answer.
	ErrSearchBaseRpc = errors.New("searchsigner: a Base source did not answer")
	// A block the source does not have.
	ErrSearchBaseNoBlock = errors.New("searchsigner: a Base source has no such block")
)

// One JSON-RPC source over HTTPS.
type searchBaseRpcSource struct {
	name     string
	url      *url.URL
	client   *http.Client
	settings *SearchSignerSettings
	nextId   atomic.Uint64
}

// A source named name (cdp, alchemy: what metrics and errors show) at rawUrl, an https URL from vault whose path may
// hold the provider's key, through client.
func NewSearchBaseRpcSource(name string, rawUrl string, client *http.Client, settings *SearchSignerSettings) (SearchBaseSource, error) {
	if settings == nil {
		settings = DefaultSearchSignerSettings()
	}
	if name == "" {
		return nil, errors.New("searchsigner: a Base source needs a name")
	}
	parsed, err := url.Parse(rawUrl)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Fragment != "" {
		// never the URL, which may hold the key
		return nil, fmt.Errorf("searchsigner: the Base source %s's URL is no https URL", name)
	}
	if client == nil {
		return nil, fmt.Errorf("searchsigner: the Base source %s has no client", name)
	}
	// net/http names the URL, and so the key, to a redirect's target as its Referer
	return &searchBaseRpcSource{name: name, url: parsed, client: sidecar.HttpClientWithoutRedirects(client), settings: settings}, nil
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) Name() string {
	return self.name
}

// An error of this source's, naming its method and what failed alone.
func (self *searchBaseRpcSource) fail(method string, what string) error {
	return fmt.Errorf("%w: %s %s: %s", ErrSearchBaseRpc, self.name, method, what)
}

// The JSON-RPC envelope.
type searchBaseRpcRequest struct {
	JsonRpc string `json:"jsonrpc"`
	Id      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type searchBaseRpcResponse struct {
	JsonRpc string          `json:"jsonrpc"`
	Id      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code int `json:"code"`
	} `json:"error"`
}

// One call: its result's raw JSON, "null" included.
func (self *searchBaseRpcSource) call(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.BaseCallTimeout)
	defer cancel()
	id := self.nextId.Add(1)
	body, err := json.Marshal(&searchBaseRpcRequest{JsonRpc: searchBaseJsonRpcVersion, Id: id, Method: method, Params: params})
	if err != nil {
		return nil, self.fail(method, "the request does not encode")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.url.String(), bytes.NewReader(body))
	if err != nil {
		return nil, self.fail(method, "no request")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := self.client.Do(request)
	if err != nil {
		return nil, self.fail(method, "unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, self.fail(method, "answered "+strconv.Itoa(response.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, self.settings.BaseAnswerMaxByteCount+1))
	if err != nil {
		return nil, self.fail(method, "the answer did not arrive")
	}
	if self.settings.BaseAnswerMaxByteCount < int64(len(data)) {
		return nil, self.fail(method, "the answer passes its bound")
	}
	answer := &searchBaseRpcResponse{}
	if err := json.Unmarshal(data, answer); err != nil {
		return nil, self.fail(method, "the answer is not JSON-RPC")
	}
	if answer.JsonRpc != searchBaseJsonRpcVersion || string(answer.Id) != strconv.FormatUint(id, 10) {
		return nil, self.fail(method, "the answer is not the call's")
	}
	if answer.Error != nil {
		return nil, self.fail(method, "error "+strconv.Itoa(answer.Error.Code))
	}
	if len(answer.Result) == 0 {
		return nil, self.fail(method, "no result")
	}
	return answer.Result, nil
}

// A quantity: 0x and hex digits, no leading zero but 0x0's, within bitCount bits.
func searchBaseQuantity(value string, bitCount int) (*big.Int, error) {
	digits, ok := strings.CutPrefix(value, "0x")
	if !ok || digits == "" || (1 < len(digits) && digits[0] == '0') || bitCount < 4*len(digits)-3 {
		return nil, errors.New("not a quantity")
	}
	quantity, ok := new(big.Int).SetString(digits, 16)
	if !ok || bitCount < quantity.BitLen() {
		return nil, errors.New("not a quantity")
	}
	return quantity, nil
}

// A quantity within 64 bits.
func searchBaseUint64(value string) (uint64, error) {
	quantity, err := searchBaseQuantity(value, 64)
	if err != nil {
		return 0, err
	}
	return quantity.Uint64(), nil
}

// 0x and exactly 2 × byteCount hex digits, in either case.
func searchBaseFixedBytes(value string, byteCount int) ([]byte, error) {
	digits, ok := strings.CutPrefix(value, "0x")
	if !ok || len(digits) != 2*byteCount {
		return nil, errors.New("not of its width")
	}
	return hex.DecodeString(digits)
}

// 0x and an even number of hex digits, at most maxByteCount bytes.
func searchBaseData(value string, maxByteCount int) ([]byte, error) {
	digits, ok := strings.CutPrefix(value, "0x")
	if !ok || len(digits)%2 != 0 || 2*maxByteCount < len(digits) {
		return nil, errors.New("not data within its bound")
	}
	return hex.DecodeString(digits)
}

// A 32-byte hash.
func searchBaseHash(value string) ([32]byte, error) {
	var hash [32]byte
	raw, err := searchBaseFixedBytes(value, 32)
	if err != nil {
		return hash, err
	}
	copy(hash[:], raw)
	return hash, nil
}

// A 20-byte address.
func searchBaseAddress(value string) (sidecar.WebSearchAddress, error) {
	raw, err := searchBaseFixedBytes(value, 20)
	if err != nil {
		return sidecar.WebSearchAddress{}, err
	}
	return sidecar.WebSearchAddressOf(raw)
}

// A block parameter: a tag, or a number as a quantity.
func (self SearchBaseBlockRef) param() string {
	if self.Tag != "" {
		return self.Tag
	}
	return "0x" + strconv.FormatUint(self.Number, 16)
}

// The block JSON-RPC answers, the fields the signer reads.
type searchBaseBlockJson struct {
	Number     string `json:"number"`
	Hash       string `json:"hash"`
	ParentHash string `json:"parentHash"`
	Timestamp  string `json:"timestamp"`
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) Block(ctx context.Context, block SearchBaseBlockRef) (*SearchBaseBlock, error) {
	result, err := self.call(ctx, searchBaseGetBlock, block.param(), false)
	if err != nil {
		return nil, err
	}
	if string(result) == "null" {
		return nil, fmt.Errorf("%w: %s %s", ErrSearchBaseNoBlock, self.name, block.param())
	}
	decoded := &searchBaseBlockJson{}
	if err := json.Unmarshal(result, decoded); err != nil {
		return nil, self.fail(searchBaseGetBlock, "the block does not read")
	}
	out := &SearchBaseBlock{}
	if out.Number, err = searchBaseUint64(decoded.Number); err != nil {
		return nil, self.fail(searchBaseGetBlock, "the block's number "+err.Error())
	}
	if out.Hash, err = searchBaseHash(decoded.Hash); err != nil {
		return nil, self.fail(searchBaseGetBlock, "the block's hash is "+err.Error())
	}
	if out.ParentHash, err = searchBaseHash(decoded.ParentHash); err != nil {
		return nil, self.fail(searchBaseGetBlock, "the block's parent is "+err.Error())
	}
	timestamp, err := searchBaseUint64(decoded.Timestamp)
	if err != nil || math.MaxInt64 < timestamp {
		return nil, self.fail(searchBaseGetBlock, "the block's time is not a quantity")
	}
	out.TimeS = int64(timestamp)
	if block.Tag == "" && out.Number != block.Number {
		return nil, self.fail(searchBaseGetBlock, "the block is not the one asked for")
	}
	return out, nil
}

// The log JSON-RPC answers.
type searchBaseLogJson struct {
	Address          string   `json:"address"`
	Topics           []string `json:"topics"`
	Data             string   `json:"data"`
	BlockNumber      string   `json:"blockNumber"`
	BlockHash        string   `json:"blockHash"`
	TransactionHash  string   `json:"transactionHash"`
	TransactionIndex string   `json:"transactionIndex"`
	LogIndex         string   `json:"logIndex"`
	Removed          bool     `json:"removed"`
}

// The filter as JSON-RPC takes it.
type searchBaseFilterJson struct {
	BlockHash string  `json:"blockHash,omitempty"`
	FromBlock string  `json:"fromBlock,omitempty"`
	ToBlock   string  `json:"toBlock,omitempty"`
	Address   string  `json:"address"`
	Topics    [][]any `json:"topics"`
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) Logs(ctx context.Context, filter *SearchBaseLogFilter) ([]*SearchBaseLog, error) {
	if filter == nil || (filter.BlockHash == nil && filter.ToBlock < filter.FromBlock) || self.settings.BaseLogTopicMaxCount < len(filter.Topics) {
		return nil, self.fail(searchBaseGetLogs, "no filter of its format")
	}
	encoded := &searchBaseFilterJson{Address: filter.Address.Hex(), Topics: [][]any{}}
	if filter.BlockHash != nil {
		encoded.BlockHash = "0x" + hex.EncodeToString(filter.BlockHash[:])
	} else {
		encoded.FromBlock = SearchBaseBlockRef{Number: filter.FromBlock}.param()
		encoded.ToBlock = SearchBaseBlockRef{Number: filter.ToBlock}.param()
	}
	for _, alternatives := range filter.Topics {
		values := []any{}
		for _, topic := range alternatives {
			values = append(values, "0x"+hex.EncodeToString(topic[:]))
		}
		encoded.Topics = append(encoded.Topics, values)
	}
	result, err := self.call(ctx, searchBaseGetLogs, encoded)
	if err != nil {
		return nil, err
	}
	decoded := []*searchBaseLogJson{}
	if err := json.Unmarshal(result, &decoded); err != nil {
		return nil, self.fail(searchBaseGetLogs, "the logs do not read")
	}
	if self.settings.BaseLogMaxCount < len(decoded) {
		return nil, self.fail(searchBaseGetLogs, "more logs than a block may hold")
	}
	logs := make([]*SearchBaseLog, 0, len(decoded))
	for _, raw := range decoded {
		if raw == nil || raw.Removed || self.settings.BaseLogTopicMaxCount < len(raw.Topics) {
			return nil, self.fail(searchBaseGetLogs, "a log removed or not of its format")
		}
		log := &SearchBaseLog{}
		var err error
		if log.Address, err = searchBaseAddress(raw.Address); err != nil {
			return nil, self.fail(searchBaseGetLogs, "a log's address is "+err.Error())
		}
		for _, topic := range raw.Topics {
			hash, err := searchBaseHash(topic)
			if err != nil {
				return nil, self.fail(searchBaseGetLogs, "a log's topic is "+err.Error())
			}
			log.Topics = append(log.Topics, hash)
		}
		if log.Data, err = searchBaseData(raw.Data, self.settings.BaseLogDataMaxByteCount); err != nil {
			return nil, self.fail(searchBaseGetLogs, "a log's data is "+err.Error())
		}
		if log.BlockNumber, err = searchBaseUint64(raw.BlockNumber); err != nil {
			return nil, self.fail(searchBaseGetLogs, "a log's block "+err.Error())
		}
		if log.BlockHash, err = searchBaseHash(raw.BlockHash); err != nil {
			return nil, self.fail(searchBaseGetLogs, "a log's block hash is "+err.Error())
		}
		if log.TransactionHash, err = searchBaseHash(raw.TransactionHash); err != nil {
			return nil, self.fail(searchBaseGetLogs, "a log's transaction is "+err.Error())
		}
		if log.TransactionIndex, err = searchBaseUint64(raw.TransactionIndex); err != nil {
			return nil, self.fail(searchBaseGetLogs, "a log's transaction index "+err.Error())
		}
		if log.LogIndex, err = searchBaseUint64(raw.LogIndex); err != nil {
			return nil, self.fail(searchBaseGetLogs, "a log's index "+err.Error())
		}
		if filter.BlockHash != nil && log.BlockHash != *filter.BlockHash {
			return nil, self.fail(searchBaseGetLogs, "a log of another block")
		}
		if filter.BlockHash == nil && (log.BlockNumber < filter.FromBlock || filter.ToBlock < log.BlockNumber) {
			return nil, self.fail(searchBaseGetLogs, "a log outside the range")
		}
		if log.Address != filter.Address {
			return nil, self.fail(searchBaseGetLogs, "a log of another contract")
		}
		logs = append(logs, log)
	}
	return logs, nil
}

// The transaction JSON-RPC answers, the fields the signer reads.
type searchBaseTransactionJson struct {
	Hash        string  `json:"hash"`
	From        string  `json:"from"`
	BlockNumber *string `json:"blockNumber"`
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) Transaction(ctx context.Context, hash [32]byte) (*SearchBaseTransaction, error) {
	result, err := self.call(ctx, searchBaseGetTransaction, "0x"+hex.EncodeToString(hash[:]))
	if err != nil {
		return nil, err
	}
	if string(result) == "null" {
		return nil, self.fail(searchBaseGetTransaction, "no such transaction")
	}
	decoded := &searchBaseTransactionJson{}
	if err := json.Unmarshal(result, decoded); err != nil {
		return nil, self.fail(searchBaseGetTransaction, "the transaction does not read")
	}
	out := &SearchBaseTransaction{}
	if out.Hash, err = searchBaseHash(decoded.Hash); err != nil || out.Hash != hash {
		return nil, self.fail(searchBaseGetTransaction, "the transaction is not the one asked for")
	}
	if out.From, err = searchBaseAddress(decoded.From); err != nil {
		return nil, self.fail(searchBaseGetTransaction, "the sender is "+err.Error())
	}
	if decoded.BlockNumber == nil {
		return nil, self.fail(searchBaseGetTransaction, "the transaction is pending")
	}
	if out.BlockNumber, err = searchBaseUint64(*decoded.BlockNumber); err != nil {
		return nil, self.fail(searchBaseGetTransaction, "the block "+err.Error())
	}
	return out, nil
}

// A string result.
func (self *searchBaseRpcSource) stringCall(ctx context.Context, method string, params ...any) (string, error) {
	result, err := self.call(ctx, method, params...)
	if err != nil {
		return "", err
	}
	var value string
	if err := json.Unmarshal(result, &value); err != nil {
		return "", self.fail(method, "the result is no string")
	}
	return value, nil
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) Code(ctx context.Context, address sidecar.WebSearchAddress, block SearchBaseBlockRef) ([]byte, error) {
	value, err := self.stringCall(ctx, searchBaseGetCode, address.Hex(), block.param())
	if err != nil {
		return nil, err
	}
	code, err := searchBaseData(value, int(self.settings.BaseAnswerMaxByteCount))
	if err != nil {
		return nil, self.fail(searchBaseGetCode, "the code is "+err.Error())
	}
	return code, nil
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) TransactionCount(ctx context.Context, address sidecar.WebSearchAddress, block SearchBaseBlockRef) (uint64, error) {
	value, err := self.stringCall(ctx, searchBaseGetNonceCount, address.Hex(), block.param())
	if err != nil {
		return 0, err
	}
	count, err := searchBaseUint64(value)
	if err != nil {
		return 0, self.fail(searchBaseGetNonceCount, "the count "+err.Error())
	}
	return count, nil
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) Balance(ctx context.Context, address sidecar.WebSearchAddress, block SearchBaseBlockRef) (*big.Int, error) {
	value, err := self.stringCall(ctx, searchBaseGetBalance, address.Hex(), block.param())
	if err != nil {
		return nil, err
	}
	balance, err := searchBaseQuantity(value, 256)
	if err != nil {
		return nil, self.fail(searchBaseGetBalance, "the balance "+err.Error())
	}
	return balance, nil
}

// The call eth_call takes.
type searchBaseCallJson struct {
	To   string `json:"to"`
	Data string `json:"data"`
}

// See SearchBaseSource.
func (self *searchBaseRpcSource) TokenBalance(ctx context.Context, token sidecar.WebSearchAddress, holder sidecar.WebSearchAddress, block SearchBaseBlockRef) (*big.Int, error) {
	data := make([]byte, 0, len(searchBaseBalanceOfSelector)+32)
	data = append(data, searchBaseBalanceOfSelector...)
	// the address left-padded to its 32-byte word
	data = append(data, make([]byte, 32-len(holder))...)
	data = append(data, holder[:]...)
	value, err := self.stringCall(ctx, searchBaseCall, &searchBaseCallJson{To: token.Hex(), Data: "0x" + hex.EncodeToString(data)}, block.param())
	if err != nil {
		return nil, err
	}
	word, err := searchBaseFixedBytes(value, 32)
	if err != nil {
		return nil, self.fail(searchBaseCall, "balanceOf's word is "+err.Error())
	}
	return new(big.Int).SetBytes(word), nil
}
