// Base, read twice (DESIGN-COMPUTE §21.5's Base read twice and Finality and attribution, D-SRCH-11, D-SRCH-13;
// SRCH-M13-04): the signer reads Base through at least two providers that share no infrastructure, Coinbase's CDP
// Node and Alchemy at launch (SearchBaseSource, base_rpc.go, their URLs and keys from vault through the host), and
// takes a fact about a finalized block only where every source it reads reports it alike:
//
//	finalized  the highest block every source has finalized: the least of their finalized heads, so a source behind
//	           holds the cursor and no source's answer is taken for a block another has not finalized
//	block      each source's block by number, the same hash, parent and time from each, else ErrSearchBaseDisagree
//	logs       each source's logs of a block by its hash, the same set from each, else ErrSearchBaseDisagree; a block's
//	           logs come whole or the call fails and the block is read again
//	sender     a settlement's sender from each source, the same from each, else ErrSearchBaseDisagree
//	payee      a payee's code, transaction count, ETH and USDC balance at latest from either source, the first that
//	           answers (the screen's payee_fresh, SRCH-M13-05)
//
// USDC's two events the settlement and transfer watchers read (the event signatures' Keccak-256, constants of the
// format): AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce) and Transfer(address indexed from,
// address indexed to, uint256 value). Safe for concurrent use.

package searchsigner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"golang.org/x/crypto/sha3"

	"github.com/urnetwork/sidecar"
)

// A block parameter's tags: identifiers of JSON-RPC's format.
const (
	SearchBaseTagFinalized = "finalized"
	SearchBaseTagLatest    = "latest"
)

// Keccak-256 of the parts in order.
func searchBaseKeccak(parts ...[]byte) [32]byte {
	hash := sha3.NewLegacyKeccak256()
	for _, part := range parts {
		hash.Write(part)
	}
	var out [32]byte
	hash.Sum(out[:0])
	return out
}

// The two events' topics.
var (
	searchBaseAuthorizationUsedTopic = searchBaseKeccak([]byte("AuthorizationUsed(address,bytes32)"))
	searchBaseTransferTopic          = searchBaseKeccak([]byte("Transfer(address,address,uint256)"))
)

// An address as an indexed topic: left-padded to 32 bytes.
func searchBaseAddressTopic(address sidecar.WebSearchAddress) [32]byte {
	var topic [32]byte
	copy(topic[len(topic)-len(address):], address[:])
	return topic
}

// The address a topic holds, false where its first 12 bytes are not zero.
func searchBaseTopicAddress(topic [32]byte) (sidecar.WebSearchAddress, bool) {
	var address sidecar.WebSearchAddress
	for _, b := range topic[:len(topic)-len(address)] {
		if b != 0 {
			return address, false
		}
	}
	copy(address[:], topic[len(topic)-len(address):])
	return address, true
}

// Sources disagreeing on a fact about one block: signing and settlement pause and page.
var ErrSearchBaseDisagree = errors.New("searchsigner: Base's sources disagree")

// Too few sources to take any block as final.
var ErrSearchBaseSources = errors.New("searchsigner: too few Base sources")

// A block, by a tag or a number.
type SearchBaseBlockRef struct {
	// finalized or latest; empty to read Number.
	Tag    string
	Number uint64
}

// A block's header, the fields the signer reads.
type SearchBaseBlock struct {
	Number     uint64
	Hash       [32]byte
	ParentHash [32]byte
	// Unix seconds.
	TimeS int64
}

// eth_getLogs's filter: a block by hash, or a range of numbers; one contract; topics by position, each a set of
// alternatives, an empty set matching any.
type SearchBaseLogFilter struct {
	BlockHash *[32]byte
	FromBlock uint64
	ToBlock   uint64
	Address   sidecar.WebSearchAddress
	Topics    [][][32]byte
}

// One log.
type SearchBaseLog struct {
	Address          sidecar.WebSearchAddress
	Topics           [][32]byte
	Data             []byte
	BlockNumber      uint64
	BlockHash        [32]byte
	TransactionHash  [32]byte
	TransactionIndex uint64
	LogIndex         uint64
}

// Whether two logs are one.
func (self *SearchBaseLog) equal(other *SearchBaseLog) bool {
	return self.Address == other.Address && slices.Equal(self.Topics, other.Topics) && bytes.Equal(self.Data, other.Data) &&
		self.BlockNumber == other.BlockNumber && self.BlockHash == other.BlockHash && self.TransactionHash == other.TransactionHash &&
		self.TransactionIndex == other.TransactionIndex && self.LogIndex == other.LogIndex
}

// A transaction, the fields the signer reads.
type SearchBaseTransaction struct {
	Hash        [32]byte
	From        sidecar.WebSearchAddress
	BlockNumber uint64
}

// One Base JSON-RPC provider (see the file header). Safe for concurrent use.
type SearchBaseSource interface {
	// The source's name for metrics and errors (cdp, alchemy): never its URL, which holds its key.
	Name() string
	Block(ctx context.Context, block SearchBaseBlockRef) (*SearchBaseBlock, error)
	Logs(ctx context.Context, filter *SearchBaseLogFilter) ([]*SearchBaseLog, error)
	Transaction(ctx context.Context, hash [32]byte) (*SearchBaseTransaction, error)
	Code(ctx context.Context, address sidecar.WebSearchAddress, block SearchBaseBlockRef) ([]byte, error)
	TransactionCount(ctx context.Context, address sidecar.WebSearchAddress, block SearchBaseBlockRef) (uint64, error)
	Balance(ctx context.Context, address sidecar.WebSearchAddress, block SearchBaseBlockRef) (*big.Int, error)
	TokenBalance(ctx context.Context, token sidecar.WebSearchAddress, holder sidecar.WebSearchAddress, block SearchBaseBlockRef) (*big.Int, error)
}

// The sources read together (see the file header).
type SearchBaseReader struct {
	sources  []SearchBaseSource
	settings *SearchSignerSettings
}

// The reader over sources, which may be fewer than AgreeingSourceCount: then no block is ever final, and every call
// that needs agreement answers ErrSearchBaseSources.
func NewSearchBaseReader(sources []SearchBaseSource, settings *SearchSignerSettings) (*SearchBaseReader, error) {
	if settings == nil {
		settings = DefaultSearchSignerSettings()
	}
	names := map[string]bool{}
	for _, source := range sources {
		if source == nil {
			return nil, errors.New("searchsigner: a nil Base source")
		}
		if names[source.Name()] {
			return nil, fmt.Errorf("searchsigner: two Base sources named %s", source.Name())
		}
		names[source.Name()] = true
	}
	return &SearchBaseReader{sources: slices.Clone(sources), settings: settings}, nil
}

// The sources, in the order given.
func (self *SearchBaseReader) Sources() []SearchBaseSource {
	return slices.Clone(self.sources)
}

// Whether there are sources enough to take a block as final.
func (self *SearchBaseReader) enough() bool {
	return self.settings.AgreeingSourceCount <= len(self.sources)
}

// The highest block every source has finalized.
func (self *SearchBaseReader) Finalized(ctx context.Context) (uint64, error) {
	if !self.enough() {
		return 0, ErrSearchBaseSources
	}
	var lowest uint64
	for i, source := range self.sources {
		block, err := source.Block(ctx, SearchBaseBlockRef{Tag: SearchBaseTagFinalized})
		if err != nil {
			return 0, err
		}
		if i == 0 || block.Number < lowest {
			lowest = block.Number
		}
	}
	return lowest, nil
}

// Block number as every source reports it; ErrSearchBaseDisagree where any differs.
func (self *SearchBaseReader) AgreedBlock(ctx context.Context, number uint64) (*SearchBaseBlock, error) {
	if !self.enough() {
		return nil, ErrSearchBaseSources
	}
	var agreed *SearchBaseBlock
	for _, source := range self.sources {
		block, err := source.Block(ctx, SearchBaseBlockRef{Number: number})
		if err != nil {
			return nil, err
		}
		if agreed == nil {
			agreed = block
		} else if *agreed != *block {
			return nil, fmt.Errorf("%w: block %d", ErrSearchBaseDisagree, number)
		}
	}
	return agreed, nil
}

// The logs of the block hash as every source reports them, in the first source's order; ErrSearchBaseDisagree where
// any reports another set.
func (self *SearchBaseReader) AgreedLogs(ctx context.Context, filter *SearchBaseLogFilter) ([]*SearchBaseLog, error) {
	if !self.enough() {
		return nil, ErrSearchBaseSources
	}
	var agreed []*SearchBaseLog
	for i, source := range self.sources {
		logs, err := source.Logs(ctx, filter)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			agreed = logs
			continue
		}
		if len(logs) != len(agreed) {
			return nil, fmt.Errorf("%w: a block's logs", ErrSearchBaseDisagree)
		}
		for _, log := range logs {
			if !slices.ContainsFunc(agreed, log.equal) {
				return nil, fmt.Errorf("%w: a block's logs", ErrSearchBaseDisagree)
			}
		}
	}
	return agreed, nil
}

// A transaction's sender as every source reports it; ErrSearchBaseDisagree where any differs.
func (self *SearchBaseReader) AgreedSender(ctx context.Context, hash [32]byte) (sidecar.WebSearchAddress, error) {
	if !self.enough() {
		return sidecar.WebSearchAddress{}, ErrSearchBaseSources
	}
	var agreed *SearchBaseTransaction
	for _, source := range self.sources {
		transaction, err := source.Transaction(ctx, hash)
		if err != nil {
			return sidecar.WebSearchAddress{}, err
		}
		if agreed == nil {
			agreed = transaction
		} else if *agreed != *transaction {
			return sidecar.WebSearchAddress{}, fmt.Errorf("%w: a transaction's sender", ErrSearchBaseDisagree)
		}
	}
	return agreed.From, nil
}

// A payee's state at Base's latest block (§21.5's Screening the payee): its code, its transaction count and its ETH
// and USDC balances, any of which turns away a payee with a past once the policy sets payee_fresh.
type SearchBasePayeeState struct {
	CodeByteCount    int
	TransactionCount uint64
	EthBalance       *big.Int
	TokenBalance     *big.Int
}

// Whether the payee has no past at all.
func (self *SearchBasePayeeState) Fresh() bool {
	return self.CodeByteCount == 0 && self.TransactionCount == 0 && self.EthBalance.Sign() == 0 && self.TokenBalance.Sign() == 0
}

// payee's state at latest from either source, the first whose four reads all answer; the last error where none does.
func (self *SearchBaseReader) PayeeState(ctx context.Context, payee sidecar.WebSearchAddress, token sidecar.WebSearchAddress) (*SearchBasePayeeState, error) {
	if len(self.sources) == 0 {
		return nil, ErrSearchBaseSources
	}
	latest := SearchBaseBlockRef{Tag: SearchBaseTagLatest}
	var lastErr error
	for _, source := range self.sources {
		state, err := func() (*SearchBasePayeeState, error) {
			code, err := source.Code(ctx, payee, latest)
			if err != nil {
				return nil, err
			}
			count, err := source.TransactionCount(ctx, payee, latest)
			if err != nil {
				return nil, err
			}
			eth, err := source.Balance(ctx, payee, latest)
			if err != nil {
				return nil, err
			}
			balance, err := source.TokenBalance(ctx, token, payee, latest)
			if err != nil {
				return nil, err
			}
			return &SearchBasePayeeState{CodeByteCount: len(code), TransactionCount: count, EthBalance: eth, TokenBalance: balance}, nil
		}()
		if err == nil {
			return state, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
