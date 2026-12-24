//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a call costs, and the limit no check passes. A price is a provider's list price, read on the day the table
// names. Before a call is sent, the most it can cost is held back; its answer's own usage then says what it did cost.
// A call whose usage never came keeps the most it could have cost.

package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
)

// The harness of a pair.
const (
	harnessClaude  = "claude"
	harnessCodex   = "codex"
	harnessSidecar = "harness"
)

// A harness and the model it runs.
type openingPair struct {
	Name    string `json:"name"`
	Harness string `json:"harness"`
	// Its price must be in the table, and so must that of a model named with -model.
	Model string `json:"model"`
	// Why this model, for whoever changes the table.
	Why string `json:"why,omitempty"`
}

// Dollars for a million tokens of each kind.
type tokenPrices struct {
	Input          float64 `json:"input"`
	CacheWrite     float64 `json:"cache_write"`
	CacheWriteLong float64 `json:"cache_write_long"`
	CacheRead      float64 `json:"cache_read"`
	Output         float64 `json:"output"`
}

// A model's list prices.
type modelPrice struct {
	tokenPrices
	// The page they were read from.
	Source string `json:"source"`
	// A request with more input tokens than this pays Long for all of it; 0 for a model with one price.
	LongAfter int64        `json:"long_after,omitempty"`
	Long      *tokenPrices `json:"long,omitempty"`
	// Dollars for one search the provider makes.
	WebSearch float64 `json:"web_search,omitempty"`
	// The most tokens an answer holds, for a request that names no limit.
	MaxOutput int64 `json:"max_output"`
}

// The six pairs and the prices.
type openingPairs struct {
	Read   string                 `json:"read"`
	Pairs  []*openingPair         `json:"pairs"`
	Prices map[string]*modelPrice `json:"prices"`
}

//go:embed pairs.json
var openingPairsJson []byte

// The table built into the program.
func loadOpeningPairs() (*openingPairs, error) {
	pairs := &openingPairs{}
	decoder := json.NewDecoder(bytes.NewReader(openingPairsJson))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(pairs); err != nil {
		return nil, fmt.Errorf("pairs.json: %w", err)
	}
	return pairs, nil
}

// The pair of this name, with another model in place of its own when one is given.
func (self *openingPairs) pair(name string, model string) (*openingPair, *modelPrice, error) {
	for _, pair := range self.Pairs {
		if pair.Name != name {
			continue
		}
		chosen := *pair
		// a check's folder keeps what it ran, and goes on after this was worded anew
		chosen.Why = ""
		if model != "" {
			chosen.Model = model
		}
		price := self.Prices[chosen.Model]
		if price == nil || price.Output <= 0 || price.MaxOutput <= 0 {
			return nil, nil, fmt.Errorf("pairs.json has no price for the model %s, so nothing could hold the limit of money", chosen.Model)
		}
		return &chosen, price, nil
	}
	return nil, nil, fmt.Errorf("no pair is named %q", name)
}

// The tokens a provider says a call used. Input counts what neither came from its cache nor was written to it.
type modelUsage struct {
	Input          int64 `json:"input"`
	CacheWrite     int64 `json:"cache_write"`
	CacheWriteLong int64 `json:"cache_write_long"`
	CacheRead      int64 `json:"cache_read"`
	Output         int64 `json:"output"`
	WebSearches    int64 `json:"web_searches"`
}

func (self *modelUsage) add(other *modelUsage) {
	self.Input += other.Input
	self.CacheWrite += other.CacheWrite
	self.CacheWriteLong += other.CacheWriteLong
	self.CacheRead += other.CacheRead
	self.Output += other.Output
	self.WebSearches += other.WebSearches
}

// Money in billionths of a dollar, so that sums are exact.
type nanoUsd int64

const nanoUsdPerUsd = 1_000_000_000

func usdOf(dollars float64) nanoUsd {
	return nanoUsd(math.Ceil(dollars * nanoUsdPerUsd))
}

func (self nanoUsd) String() string {
	return fmt.Sprintf("$%.4f", float64(self)/nanoUsdPerUsd)
}

// What a call with this usage costs.
func (self *modelPrice) cost(usage *modelUsage) nanoUsd {
	prices := &self.tokenPrices
	prompt := usage.Input + usage.CacheWrite + usage.CacheWriteLong + usage.CacheRead
	if self.Long != nil && 0 < self.LongAfter && self.LongAfter < prompt {
		prices = self.Long
	}
	dollars := (float64(usage.Input)*prices.Input + float64(usage.CacheWrite)*prices.CacheWrite +
		float64(usage.CacheWriteLong)*prices.CacheWriteLong + float64(usage.CacheRead)*prices.CacheRead +
		float64(usage.Output)*prices.Output) / 1_000_000
	return usdOf(dollars + float64(usage.WebSearches)*self.WebSearch)
}

// The most a request can cost: each of its bytes a token at the dearest price for input, and an answer of the most
// tokens it allows. A token is never less than a byte.
func (self *modelPrice) most(requestByteCount int, maxOutput int64) nanoUsd {
	if maxOutput <= 0 || self.MaxOutput < maxOutput {
		maxOutput = self.MaxOutput
	}
	prices := &self.tokenPrices
	if self.Long != nil && self.LongAfter < int64(requestByteCount) {
		prices = self.Long
	}
	input := max(prices.Input, prices.CacheWrite, prices.CacheWriteLong)
	return usdOf((float64(requestByteCount)*input + float64(maxOutput)*prices.Output) / 1_000_000)
}

// Why no call may be sent any more.
var errMoneyLimit = errors.New("the check's limit of money is reached")

// One line of the ledger: a call sent, with what was held back for it, or a call settled, with what it cost.
type ledgerLine struct {
	Call int64 `json:"call"`
	// sent or settled
	State string      `json:"state"`
	Nano  nanoUsd     `json:"nano_usd"`
	Usage *modelUsage `json:"usage,omitempty"`
	// Whether the provider's own usage gave the cost.
	Known bool `json:"known,omitempty"`
}

const (
	ledgerSent    = "sent"
	ledgerSettled = "settled"
)

// All the money of one pair's check, over every time it was continued. Each call is written down before it is sent, so
// one that was in flight when the check was killed counts as the most it could have cost.
type moneyLedger struct {
	limit nanoUsd

	stateLock sync.Mutex
	settled   *sync.Cond
	file      *os.File
	spent     nanoUsd
	held      map[int64]nanoUsd
	next      int64
	closed    bool
}

// Opens the ledger at path, reading what earlier runs of the check spent. An empty path keeps it in memory.
func openMoneyLedger(path string, limit nanoUsd) (*moneyLedger, error) {
	ledger := &moneyLedger{limit: limit, held: map[int64]nanoUsd{}}
	ledger.settled = sync.NewCond(&ledger.stateLock)
	if path == "" {
		return ledger, nil
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	sent := map[int64]nanoUsd{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := &ledgerLine{}
		if err := json.Unmarshal(scanner.Bytes(), line); err != nil {
			// a line cut by a crash is the last one, and the call it settles stays in sent
			continue
		}
		switch line.State {
		case ledgerSent:
			sent[line.Call] = line.Nano
		case ledgerSettled:
			delete(sent, line.Call)
			ledger.spent += line.Nano
		}
		ledger.next = max(ledger.next, line.Call+1)
	}
	if err := scanner.Err(); err != nil {
		file.Close()
		return nil, err
	}
	for _, nano := range sent {
		ledger.spent += nano
	}
	ledger.file = file
	// a cut last line must not swallow the next one
	if _, err := file.WriteString("\n"); err != nil {
		file.Close()
		return nil, err
	}
	return ledger, nil
}

// Writes one line, and nothing for a ledger in memory. The caller holds stateLock.
func (self *moneyLedger) write(line *ledgerLine) error {
	if self.file == nil {
		return nil
	}
	data, err := json.Marshal(line)
	if err != nil {
		return err
	}
	_, err = self.file.Write(append(data, '\n'))
	return err
}

// Holds back the most a call can cost, waiting while other calls hold what it needs. Refuses once the limit leaves no
// room for it even when they are settled.
func (self *moneyLedger) hold(most nanoUsd) (int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for {
		if self.closed {
			return 0, errMoneyLimit
		}
		held := nanoUsd(0)
		for _, nano := range self.held {
			held += nano
		}
		if self.spent+held+most <= self.limit {
			break
		}
		if len(self.held) == 0 {
			self.closed = true
			self.settled.Broadcast()
			return 0, errMoneyLimit
		}
		self.settled.Wait()
	}
	call := self.next
	if err := self.write(&ledgerLine{Call: call, State: ledgerSent, Nano: most}); err != nil {
		return 0, err
	}
	self.next++
	self.held[call] = most
	return call, nil
}

// Replaces what was held back for a call by what it cost, or keeps it where the cost isn't known.
func (self *moneyLedger) settle(call int64, usage *modelUsage, price *modelPrice) (nanoUsd, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	nano := self.held[call]
	if usage != nil {
		nano = price.cost(usage)
	}
	delete(self.held, call)
	self.spent += nano
	self.settled.Broadcast()
	return nano, self.write(&ledgerLine{Call: call, State: ledgerSettled, Nano: nano, Usage: usage, Known: usage != nil})
}

// What was spent so far, and whether the limit has stopped the check.
func (self *moneyLedger) state() (nanoUsd, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.spent, self.closed
}

func (self *moneyLedger) close() error {
	if self.file == nil {
		return nil
	}
	return self.file.Close()
}
