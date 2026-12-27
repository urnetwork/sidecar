// computetest.FakeCryptoRates (TIER-6): the pages server's coin quotes read their USD rates from, on one loopback server.
//
//	Kraken     GET /0/public/Ticker?pair=XMRUSD
//	CoinGecko  GET /api/v3/simple/price?ids=monero
//	Coinbase   GET /v2/exchange-rates?currency=ZEC
//
// A quote needs two sources that agree, so every source answers the one rate set for the coin, unless SetSourceRate
// makes them differ. A coin with no rate answers 404 and is kept: Unscripted reads ErrFakeCryptoRailUnscripted naming it.
// Rates are the test's own round figures, never a market's.
//
// server reads fixed hosts: an end-to-end test points it here with controller.Testing_UseLoopbackCryptoRates.
//
// Safe for concurrent use.

package computetest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The sources, as server's crypto_pay.yml names them: identifiers.
const (
	FakeCryptoRateKraken    = "kraken"
	FakeCryptoRateCoingecko = "coingecko"
	FakeCryptoRateCoinbase  = "coinbase"
)

// The rates and their pages. See the file header.
type FakeCryptoRates struct {
	clock  sidecar.Clock
	server *httptest.Server

	stateLock sync.Mutex
	// by source and the coin's ticker, the source empty for every one
	rates      map[string]float64
	asked      map[string]int
	unscripted []string
}

// The pages, with rates by the coin's ticker ("XMR", "ZEC"); Close ends them.
func NewFakeCryptoRates(tickerUsd map[string]float64, clock sidecar.Clock) *FakeCryptoRates {
	rates := &FakeCryptoRates{clock: clock, rates: map[string]float64{}, asked: map[string]int{}}
	for ticker, usd := range tickerUsd {
		rates.rates["/"+ticker] = usd
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /0/public/Ticker", func(writer http.ResponseWriter, request *http.Request) {
		pair := request.URL.Query().Get("pair")
		rates.answer(writer, FakeCryptoRateKraken, strings.TrimSuffix(pair, "USD"), func(usd string, at int64) any {
			// c is the last trade: its price, then its volume
			return map[string]any{"error": []string{}, "result": map[string]any{pair: map[string]any{"c": []string{usd, "1"}}}}
		})
	})
	mux.HandleFunc("GET /api/v3/simple/price", func(writer http.ResponseWriter, request *http.Request) {
		ticker := map[string]string{"monero": "XMR"}[request.URL.Query().Get("ids")]
		rates.answer(writer, FakeCryptoRateCoingecko, ticker, func(usd string, at int64) any {
			return map[string]any{"monero": map[string]any{"usd": json.Number(usd), "last_updated_at": at}}
		})
	})
	mux.HandleFunc("GET /v2/exchange-rates", func(writer http.ResponseWriter, request *http.Request) {
		ticker := request.URL.Query().Get("currency")
		rates.answer(writer, FakeCryptoRateCoinbase, ticker, func(usd string, at int64) any {
			return map[string]any{"data": map[string]any{"currency": ticker, "rates": map[string]string{"USD": usd}}}
		})
	})
	mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		rates.answer(writer, request.URL.Path, "", nil)
	})
	rates.server = newFakeStoreServer(mux)
	return rates
}

// Ends the server.
func (self *FakeCryptoRates) Close() {
	self.server.Close()
}

// The pages' origin.
func (self *FakeCryptoRates) Url() string {
	return self.server.URL
}

// Sets ticker's rate on every source that has none of its own; 0 removes it.
func (self *FakeCryptoRates) SetRate(ticker string, usd float64) {
	self.SetSourceRate("", ticker, usd)
}

// Sets ticker's rate on source alone, so the sources disagree; 0 returns it to the coin's.
func (self *FakeCryptoRates) SetSourceRate(source string, ticker string, usd float64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if usd == 0 {
		delete(self.rates, source+"/"+ticker)
		return
	}
	self.rates[source+"/"+ticker] = usd
}

// How many times source was asked for ticker.
func (self *FakeCryptoRates) Asked(source string, ticker string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked[source+"/"+ticker]
}

// ErrFakeCryptoRailUnscripted naming every rate asked for that no one set, nil for none.
func (self *FakeCryptoRates) Unscripted() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.unscripted) == 0 {
		return nil
	}
	return fmt.Errorf("%w: the rate of %s", ErrFakeCryptoRailUnscripted, strings.Join(self.unscripted, ", "))
}

func (self *FakeCryptoRates) answer(writer http.ResponseWriter, source string, ticker string, render func(usd string, at int64) any) {
	usd := func() float64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.asked[source+"/"+ticker] += 1
		if usd, ok := self.rates[source+"/"+ticker]; ok {
			return usd
		}
		if usd, ok := self.rates["/"+ticker]; ok && render != nil {
			return usd
		}
		self.unscripted = append(self.unscripted, source+"/"+ticker)
		return 0
	}()
	if usd == 0 {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	at := int64(0)
	if self.clock != nil {
		at = self.clock.Now().Unix()
	}
	writer.Header().Set("Content-Type", "application/json")
	json.NewEncoder(writer).Encode(render(strconv.FormatFloat(usd, 'f', -1, 64), at))
}
