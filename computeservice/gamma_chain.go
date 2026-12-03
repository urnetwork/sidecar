// The chain the treasury pays gamma on (DESIGN-COMPUTE §10.2, §3.3; GAMMA-M12-01): Subtensor at runtime 493, read and
// written through GammaChain, which server implements over its chain reader (controller/gamma_chain.go, GAMMA-M12-02's
// ServerGammaChain) and passes in where it runs a treasury command, since sidecar may not import server (owner rule 2).
// The signing keys stay behind it: the mint coldkey on the hosts that run the top-up, and each K_P in its signer
// (GammaHotkeySigner, GAMMA-M12-03), so nothing here holds a key.
//
// What the treasury asks of the chain since the owner's simplification of 2026-12-02 (QD-1636): one operator's top-up
// a provider at a time, TAO bought at the venue, minted into the provider's deposit and spent whole at its service in
// one sitting, the deposit left empty (GAMMA-M12-07). So the chain gives the finalized head and its blocks, with the
// events and extrinsics the treasury follows; a deposit's balance, cap and refill bucket; GammaSpent(N, S_P, K_P); the
// TAO/USD feed and the block it was fed at; an account's free balance; a mint's simulation; and three writes, the
// mint, the deposit's cap and the spend. There is no move and no watch: a leaked K_P finds an empty deposit.
//
// Units: gamma is counted in units, 10^9 a gamma, and one gamma is one US dollar, so a gamma amount in units is its
// value in nano-USD; TAO and alpha are counted in rao, 10^9 a TAO. Accounts are 32-byte public keys, written in SS58 with
// Substrate's generic prefix 42, as Bittensor's hotkeys and coldkeys are. Nothing here decodes a call or an event with a
// guessed shape: a runtime whose shapes differ from the reviewed ones is the implementation's to refuse (§10.9).
//
// An implementation is safe for concurrent use; the values here are plain data a caller owns.

package computeservice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// Units of the chain, as §10.2 counts them: definitions, not limits.
const (
	// One gamma in units; a unit is a nano-USD.
	GammaUnitsPerGamma uint64 = 1_000_000_000
	// One TAO in rao.
	GammaRaoPerTao uint64 = 1_000_000_000
)

// SS58's form of a Bittensor account: identifiers of the format.
const (
	// Substrate's generic prefix, which Bittensor's addresses take.
	gammaSs58Prefix byte = 42
	// What the checksum's hash is keyed with.
	gammaSs58Context = "SS58PRE"
	// The checksum's length in bytes, for a 32-byte account.
	gammaSs58ChecksumByteCount = 2
	// Bitcoin's base58 digits.
	gammaBase58Digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// What an address that is not a Bittensor account's SS58 refuses with.
var ErrGammaAccountInvalid = errors.New("not an SS58 account of prefix 42")

// A chain account: a hotkey's or coldkey's 32-byte public key.
type GammaAccountId [32]byte

// The account an SS58 address names: base58 of the prefix 42, the 32 bytes and the first two bytes of BLAKE2b-512 over
// "SS58PRE", the prefix and the bytes. Any other prefix, length, digit or checksum refuses, so a mistyped address is
// never read as another account.
func ParseGammaAccountId(address string) (GammaAccountId, error) {
	var accountId GammaAccountId
	if address == "" || len(address) != len(strings.TrimSpace(address)) {
		return accountId, ErrGammaAccountInvalid
	}
	number := new(big.Int)
	base := big.NewInt(int64(len(gammaBase58Digits)))
	leadingZeroCount := 0
	leading := true
	for _, digit := range []byte(address) {
		value := strings.IndexByte(gammaBase58Digits, digit)
		if value < 0 {
			return accountId, ErrGammaAccountInvalid
		}
		if leading && value == 0 {
			leadingZeroCount += 1
			continue
		}
		leading = false
		number.Mul(number, base)
		number.Add(number, big.NewInt(int64(value)))
	}
	decoded := append(make([]byte, leadingZeroCount), number.Bytes()...)
	if len(decoded) != 1+len(accountId)+gammaSs58ChecksumByteCount || decoded[0] != gammaSs58Prefix {
		return accountId, ErrGammaAccountInvalid
	}
	payload := decoded[:1+len(accountId)]
	checksum := blake2b.Sum512(append([]byte(gammaSs58Context), payload...))
	if !slices.Equal(checksum[:gammaSs58ChecksumByteCount], decoded[1+len(accountId):]) {
		return accountId, ErrGammaAccountInvalid
	}
	copy(accountId[:], payload[1:])
	return accountId, nil
}

// The account's SS58 address, prefix 42.
func (self GammaAccountId) Ss58() string {
	payload := append([]byte{gammaSs58Prefix}, self[:]...)
	checksum := blake2b.Sum512(append([]byte(gammaSs58Context), payload...))
	data := append(payload, checksum[:gammaSs58ChecksumByteCount]...)
	number := new(big.Int).SetBytes(data)
	base := big.NewInt(int64(len(gammaBase58Digits)))
	remainder := new(big.Int)
	digits := []byte{}
	for 0 < number.Sign() {
		number.QuoRem(number, base, remainder)
		digits = append(digits, gammaBase58Digits[remainder.Int64()])
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		digits = append(digits, gammaBase58Digits[0])
	}
	slices.Reverse(digits)
	return string(digits)
}

// The address, as a log or a command prints an account: public on chain.
func (self GammaAccountId) String() string {
	return self.Ss58()
}

// A block's or an extrinsic's 32-byte BLAKE2b-256 hash.
type GammaHash [32]byte

// The hash in hex, 0x first, as the chain's explorers write it.
func (self GammaHash) Hex() string {
	return "0x" + hex.EncodeToString(self[:])
}

// A finalized block: its number and hash.
type GammaBlockRef struct {
	Number uint64
	Hash   GammaHash
}

// What an event the treasury follows is (§10.2), as runtime 493's metadata names them.
type GammaEventKind int

// Identifiers.
const (
	// SubtensorModule.GammaSpent: a hotkey spent from its deposit at a service.
	GammaEventSpent GammaEventKind = 1
	// SubtensorModule.GammaMinted: a coldkey minted into a hotkey's deposit.
	GammaEventMinted GammaEventKind = 2
	// SubtensorModule.GammaMoved: a coldkey moved a deposit's balance to another hotkey, which the treasury never asks
	// for since QD-1636, so one from URnetwork's coldkey is a leak.
	GammaEventMoved GammaEventKind = 3
	// Balances.Transfer: TAO moved between accounts, as a venue's withdrawal reaches the mint coldkey.
	GammaEventTransfer GammaEventKind = 4
)

// The event's name in the runtime's metadata.
func (self GammaEventKind) String() string {
	switch self {
	case GammaEventSpent:
		return "SubtensorModule.GammaSpent"
	case GammaEventMinted:
		return "SubtensorModule.GammaMinted"
	case GammaEventMoved:
		return "SubtensorModule.GammaMoved"
	case GammaEventTransfer:
		return "Balances.Transfer"
	}
	return fmt.Sprintf("event %d", int(self))
}

// One event of a block the treasury follows, its fields by kind; the others are zero.
type GammaEvent struct {
	Kind GammaEventKind
	// Its place among the block's events, and the extrinsic that emitted it, -1 outside any.
	Index          int
	ExtrinsicIndex int64
	// The subnet: spent, minted, moved.
	Netuid uint32
	// The deposit's hotkey: spent, minted; moved's origin.
	Hotkey GammaAccountId
	// The service spent at: spent.
	Service GammaAccountId
	// The deposit's coldkey: minted, moved.
	Coldkey GammaAccountId
	// moved's destination hotkey; transfer's receiver.
	To GammaAccountId
	// transfer's sender.
	From GammaAccountId
	// Gamma in units: spent's amount, moved's amount, minted's gamma.
	GammaUnits uint64
	// TAO in rao: minted's TAO, transfer's amount.
	TaoRao uint64
	// minted's alpha in rao and its value in gamma units.
	AlphaRao   uint64
	ValueUnits uint64
	// minted's daily spend cap in gamma units; nil sets none.
	DailySpendCapUnits *uint64
}

// One extrinsic of a block.
type GammaExtrinsic struct {
	// Its place in the block.
	Index int
	// Its hash, which is how the treasury knows its own (§10.5: runtime 493 has no spend reference to match).
	Hash GammaHash
	// Its signer; nil for an unsigned one.
	Signer *GammaAccountId
	// "Pallet.call", as the runtime's metadata names it.
	Call string
}

// A finalized block as the treasury reads it.
type GammaBlock struct {
	Ref GammaBlockRef
	// The runtime that executed it.
	SpecVersion uint32
	// Its events the treasury follows, in order, and every extrinsic.
	Events     []*GammaEvent
	Extrinsics []*GammaExtrinsic
}

// A deposit, GammaDeposits(netuid, hotkey): since runtime 493 only its own hotkey spends it (§10.2).
type GammaDeposit struct {
	Netuid  uint32
	Hotkey  GammaAccountId
	Coldkey GammaAccountId
	// What it holds, in gamma units.
	BalanceUnits uint64
	// Its daily spend cap in gamma units, refilling over about a day of blocks; nil for none, 0 pausing it.
	DailySpendCapUnits *uint64
	// The cap's bucket: what it allowed at BucketBlock.
	BucketAvailableUnits uint64
	BucketBlock          uint64
}

// The oracle's TaoUsdPrice: gamma units, nano-USD, per TAO.
type GammaTaoUsdPrice struct {
	// The price a mint takes, which falls at once and rises at most about 2% an hour (§10.2).
	AcceptedUnitsPerTao uint64
	// The feed's own last price.
	FeedUnitsPerTao uint64
	// The block it was fed at.
	FedAtBlock uint64
}

// How many blocks old the feed is at head; 0 where it was fed at or after head.
func (self *GammaTaoUsdPrice) AgeBlocks(head uint64) uint64 {
	if head <= self.FedAtBlock {
		return 0
	}
	return head - self.FedAtBlock
}

// The part of System.Account the treasury reads.
type GammaAccount struct {
	Nonce uint32
	// Free and frozen TAO, in rao.
	FreeRao   uint64
	FrozenRao uint64
}

// The chain's own simulation of a mint (GammaRuntimeApi_sim_mint_gamma), as of a block.
type GammaMintSimulation struct {
	// The alpha the TAO would buy, in rao, its value and the gamma it would give, in gamma units.
	AlphaRao   uint64
	ValueUnits uint64
	GammaUnits uint64
	// The SubtensorModule error that would stop it, or "other"; empty where it would pass.
	Error string
}

// A mint_gamma the mint coldkey signs (§10.2): TAO into a deposit.
type GammaMint struct {
	// The deposit: the provider's subnet N and URnetwork's API-key hotkey K_P there, a triple compute_gamma.yml lists.
	Netuid uint32
	Hotkey GammaAccountId
	// The TAO it mints with, in rao.
	TaoRao uint64
	// The least gamma it may give, in units, so a price that moved past the simulation refuses it.
	MinGammaUnits uint64
	// The deposit's daily spend cap it sets, in units; nil sets none.
	DailySpendCapUnits *uint64
}

// A spend_gamma(S_P, N, amount), which K_P signs through its signer (§10.2, §10.5).
type GammaSpend struct {
	// The provider's service hotkey S_P on subnet N.
	Service GammaAccountId
	Netuid  uint32
	// The deposit's own hotkey, K_P, which signs it.
	Hotkey GammaAccountId
	// What it spends, in gamma units.
	AmountUnits uint64
}

// Subtensor as the treasury reads and writes it (§10.2): server's ServerGammaChain (GAMMA-M12-02), over the chain
// reader server already runs. Reads take a finalized block, so a caller reads one consistent state; a block past the
// finalized head, or one whose runtime's shapes differ from the reviewed ones, refuses. Each write is signed with a
// mortal era born at a finalized block and judged by the chain's own validation before it is submitted, and answers
// its extrinsic's hash once the node took it; the caller then finds it in a finalized block by that hash.
type GammaChain interface {
	// The last GRANDPA-finalized block.
	FinalizedHead(ctx context.Context) (*GammaBlockRef, error)
	// A finalized block, its events decoded by the runtime that executed it.
	Block(ctx context.Context, number uint64) (*GammaBlock, error)
	// The deposit at (netuid, hotkey), nil where there is none.
	Deposit(ctx context.Context, at *GammaBlockRef, netuid uint32, hotkey GammaAccountId) (*GammaDeposit, error)
	// GammaSpent(netuid, service, hotkey): what hotkey has spent at service, in gamma units, a total that only grows.
	Spent(ctx context.Context, at *GammaBlockRef, netuid uint32, service GammaAccountId, hotkey GammaAccountId) (uint64, error)
	// The TAO/USD feed, nil where none has fed.
	TaoUsdPrice(ctx context.Context, at *GammaBlockRef) (*GammaTaoUsdPrice, error)
	// An account's balances; an absent account holds nothing.
	Account(ctx context.Context, at *GammaBlockRef, account GammaAccountId) (*GammaAccount, error)
	// The chain's simulation of minting taoRao into netuid's gamma.
	SimulateMint(ctx context.Context, at *GammaBlockRef, netuid uint32, taoRao uint64) (*GammaMintSimulation, error)

	// mint_gamma by the mint coldkey, on the hosts that hold it.
	Mint(ctx context.Context, mint *GammaMint) (GammaHash, error)
	// The deposit's daily spend cap, in gamma units, by the mint coldkey: 0 pauses it.
	SetCap(ctx context.Context, netuid uint32, hotkey GammaAccountId, capUnits uint64) (GammaHash, error)
	// spend_gamma, signed by the deposit's hotkey through its signer.
	Spend(ctx context.Context, spend *GammaSpend) (GammaHash, error)
}
