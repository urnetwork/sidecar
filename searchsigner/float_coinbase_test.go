package searchsigner

// coinbaseSearchFloatFunder (SRCH-M13-06) against a loopback TLS server that answers as Coinbase Prime's documented
// withdrawal and transaction routes do, checking every request's signature: the withdrawal's body, a lost answer found
// by its key in the listing, a key Prime already used, another chain refused unasked, the listing's pages and
// statuses, and the credentials' file read and refused without quoting it. The server is the test's reading of Prime's
// documentation, so it proves the funder's own logic, not Prime's behaviour.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The test's credentials, made up.
const (
	testPrimeAccessKey   = "test-access-key"
	testPrimePassphrase  = "test-passphrase"
	testPrimeSigningKey  = "test-signing-key-0123456789"
	testPrimePortfolioId = "portfolio-0001"
	testPrimeWalletId    = "wallet-0001"
)

// A loopback stand-in for Prime's two routes.
type testPrime struct {
	t     testing.TB
	clock sidecar.Clock

	stateLock    sync.Mutex
	transactions []*coinbaseSearchFloatTransaction
	creates      int
	lists        int
	// the next create is made and answered 500, as if its answer were lost
	loseNext bool
	// each listing's page size
	pageSize int
	// the last create's body
	lastBody map[string]any
}

// Fails unless request carries the test's credentials and a signature of its timestamp, method, path and body.
func (self *testPrime) checkSignature(request *http.Request, body []byte) error {
	if request.Header.Get(coinbaseSearchFloatKeyHeader) != testPrimeAccessKey || request.Header.Get(coinbaseSearchFloatPassphraseHeader) != testPrimePassphrase {
		return errors.New("the credentials are not the test's")
	}
	timestamp := request.Header.Get(coinbaseSearchFloatTimestampHeader)
	if timestamp != strconv.FormatInt(self.clock.Now().Unix(), 10) {
		return errors.New("the timestamp is not the clock's")
	}
	mac := hmac.New(sha256.New, []byte(testPrimeSigningKey))
	mac.Write([]byte(timestamp + request.Method + request.URL.Path))
	mac.Write(body)
	if request.Header.Get(coinbaseSearchFloatSignatureHeader) != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
		return errors.New("the signature does not verify")
	}
	return nil
}

func (self *testPrime) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body)
	if err := self.checkSignature(request, body); err != nil {
		self.t.Errorf("prime: %v", err)
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	withdrawals := fmt.Sprintf(coinbaseSearchFloatWithdrawalsPath, testPrimePortfolioId, testPrimeWalletId)
	transactions := fmt.Sprintf(coinbaseSearchFloatTransactionsPath, testPrimePortfolioId, testPrimeWalletId)
	switch {
	case request.Method == http.MethodPost && request.URL.Path == withdrawals:
		self.creates += 1
		parsed := map[string]any{}
		if err := json.Unmarshal(body, &parsed); err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		self.lastBody = parsed
		key, _ := parsed["idempotency_key"].(string)
		for _, transaction := range self.transactions {
			if transaction.IdempotencyKey == key {
				// Prime refuses a key already used
				writer.WriteHeader(http.StatusConflict)
				return
			}
		}
		amount, _ := parsed["amount"].(string)
		transaction := &coinbaseSearchFloatTransaction{
			Id: fmt.Sprintf("tx-%d", len(self.transactions)+1), Type: coinbaseSearchFloatWithdrawalType, Status: "TRANSACTION_CREATED",
			Symbol: coinbaseSearchFloatSymbol, Amount: amount, IdempotencyKey: key,
		}
		self.transactions = append(self.transactions, transaction)
		if self.loseNext {
			self.loseNext = false
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		json.NewEncoder(writer).Encode(map[string]any{"activity_id": "activity-1", "transaction_id": transaction.Id})
	case request.Method == http.MethodGet && request.URL.Path == transactions:
		self.lists += 1
		query := request.URL.Query()
		if query.Get("types") != coinbaseSearchFloatWithdrawalType || query.Get("start_time") == "" {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		start := 0
		if cursor := query.Get("cursor"); cursor != "" {
			start, _ = strconv.Atoi(cursor)
		}
		size := self.pageSize
		if size <= 0 {
			size = len(self.transactions) + 1
		}
		end := min(len(self.transactions), start+size)
		page := map[string]any{"transactions": self.transactions[start:end]}
		if end < len(self.transactions) {
			page["pagination"] = map[string]any{"next_cursor": strconv.Itoa(end), "has_next": true}
		} else {
			page["pagination"] = map[string]any{"next_cursor": "", "has_next": false}
		}
		json.NewEncoder(writer).Encode(page)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

// The credentials' vault file.
func testPrimeFile() []byte {
	return []byte("access_key: " + testPrimeAccessKey + "\npassphrase: " + testPrimePassphrase + "\nsigning_key: " + testPrimeSigningKey +
		"\nportfolio_id: " + testPrimePortfolioId + "\nwallet_id: " + testPrimeWalletId + "\n")
}

// A funder over a fresh stand-in, settings on chain eip155:84532 so the test's withdrawals pass the chain check.
func newTestPrimeFunder(t testing.TB) (*coinbaseSearchFloatFunder, *testPrime) {
	t.Helper()
	clock := sidecartest.NewFakeClock(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	prime := &testPrime{t: t, clock: clock}
	server := httptest.NewTLSServer(prime)
	t.Cleanup(server.Close)
	settings := DefaultSearchSignerSettings()
	settings.FloatFunderUrl = server.URL
	settings.FloatFunderChain = "eip155:84532"
	funder, err := newCoinbaseSearchFloatFunder(func(name string) ([]byte, error) {
		if name != SearchSignerRefillFileName {
			return nil, errors.New("no such file")
		}
		return testPrimeFile(), nil
	}, server.Client(), clock, settings)
	if err != nil {
		t.Fatal(err)
	}
	return funder, prime
}

// A withdrawal for the test's payer.
func testPrimeWithdrawal(key string, amount uint64) *SearchFloatWithdrawal {
	return &SearchFloatWithdrawal{Key: key, Amount: amount, To: testSearchSignerAddress("payer"), Asset: testSearchSignerAddress("asset"), Network: "eip155:84532"}
}

// The withdrawal's body as Prime takes it, every request signed, and the answer read as a pending withdrawal.
func TestSearchFloatCoinbaseWithdraw(t *testing.T) {
	funder, prime := newTestPrimeFunder(t)
	state, err := funder.Withdraw(t.Context(), testPrimeWithdrawal("key-one", 30_000))
	if err != nil {
		t.Fatal(err)
	}
	if state.Key != "key-one" || state.Amount != 30_000 || state.Status != SearchFloatWithdrawalPending || state.Id != "tx-1" {
		t.Fatalf("the withdrawal answered %+v", state)
	}
	payer := testSearchSignerAddress("payer")
	body := prime.lastBody
	address, _ := body["blockchain_address"].(map[string]any)
	network, _ := address["network"].(map[string]any)
	if body["amount"] != "0.030000" || body["destination_type"] != coinbaseSearchFloatDestinationType || body["currency_symbol"] != "USDC" ||
		body["idempotency_key"] != "key-one" || address["address"] != payer.ChecksumHex() || network["id"] != "base" || network["type"] != "mainnet" {
		t.Fatalf("the withdrawal's body was %v", body)
	}
}

// A create whose answer is lost is found by its key in the listing and answered from there; a second ask under the key,
// which Prime refuses as used, is answered from the listing too; one withdrawal is made in all.
func TestSearchFloatCoinbaseLostAnswer(t *testing.T) {
	funder, prime := newTestPrimeFunder(t)
	prime.loseNext = true
	state, err := funder.Withdraw(t.Context(), testPrimeWithdrawal("key-lost", 10_000))
	if err != nil || state.Key != "key-lost" || state.Amount != 10_000 || state.Status != SearchFloatWithdrawalPending {
		t.Fatalf("a lost answer came to %+v, %v", state, err)
	}
	state, err = funder.Withdraw(t.Context(), testPrimeWithdrawal("key-lost", 10_000))
	if err != nil || state.Key != "key-lost" {
		t.Fatalf("a key already used came to %+v, %v", state, err)
	}
	if len(prime.transactions) != 1 || prime.lists != 2 {
		t.Fatalf("Prime holds %d withdrawals after %d listings, want 1 and 2", len(prime.transactions), prime.lists)
	}
}

// A redirect is Prime's answer and followed nowhere: net/http hands a redirect's target every header but Authorization
// and the cookies, on any host, so the funder's key and passphrase would go with it.
func TestSearchFloatCoinbaseFollowsNoRedirect(t *testing.T) {
	funder, _ := newTestPrimeFunder(t)
	var followed atomic.Int64
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
	}))
	defer target.Close()
	var status atomic.Int64
	prime := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, int(status.Load()))
	}))
	defer prime.Close()
	base, err := url.Parse(prime.URL)
	if err != nil {
		t.Fatal(err)
	}
	funder.base = base
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		status.Store(int64(code))
		if state, err := funder.Withdraw(t.Context(), testPrimeWithdrawal("key-moved", 10_000)); err == nil {
			t.Errorf("a withdrawal redirected with %d came to %+v", code, state)
		}
	}
	if count := followed.Load(); count != 0 {
		t.Errorf("the redirect's target got %d requests with the funder's credentials", count)
	}
}

// A withdrawal on another chain than the funder's is refused before any request.
func TestSearchFloatCoinbaseRefusesAnotherChain(t *testing.T) {
	funder, prime := newTestPrimeFunder(t)
	request := testPrimeWithdrawal("key-chain", 10_000)
	request.Network = "eip155:8453"
	if _, err := funder.Withdraw(t.Context(), request); !errors.Is(err, ErrSearchFloatFunder) {
		t.Fatalf("a withdrawal on another chain answered %v", err)
	}
	if _, err := funder.Withdraw(t.Context(), testPrimeWithdrawal("key-zero", 0)); err == nil {
		t.Fatal("a withdrawal of nothing was asked")
	}
	if prime.creates != 0 || prime.lists != 0 {
		t.Fatalf("a refused withdrawal reached Prime: %d creates, %d listings", prime.creates, prime.lists)
	}
}

// The listing read page by page: every USDC withdrawal with its key, amount and status, a deposit, another currency and
// a withdrawal with no key skipped, a signed amount read as its magnitude; a listing past its pages refused.
func TestSearchFloatCoinbaseListing(t *testing.T) {
	funder, prime := newTestPrimeFunder(t)
	prime.pageSize = 2
	prime.transactions = []*coinbaseSearchFloatTransaction{
		{Id: "a", Type: coinbaseSearchFloatWithdrawalType, Status: coinbaseSearchFloatStatusDone, Symbol: "USDC", Amount: "0.5", IdempotencyKey: "key-a"},
		{Id: "b", Type: "DEPOSIT", Status: coinbaseSearchFloatStatusDone, Symbol: "USDC", Amount: "1", IdempotencyKey: "key-b"},
		{Id: "c", Type: coinbaseSearchFloatWithdrawalType, Status: coinbaseSearchFloatStatusRejected, Symbol: "USDC", Amount: "-0.010000", IdempotencyKey: "key-c"},
		{Id: "d", Type: coinbaseSearchFloatWithdrawalType, Status: "TRANSACTION_PROCESSING", Symbol: "ETH", Amount: "1", IdempotencyKey: "key-d"},
		{Id: "e", Type: coinbaseSearchFloatWithdrawalType, Status: "TRANSACTION_PROCESSING", Symbol: "USDC", Amount: "2.000001", IdempotencyKey: "key-e"},
		{Id: "f", Type: coinbaseSearchFloatWithdrawalType, Status: coinbaseSearchFloatStatusDone, Symbol: "USDC", Amount: "3"},
	}
	withdrawals, err := funder.Withdrawals(t.Context(), time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	want := []SearchFloatWithdrawalState{
		{Key: "key-a", Amount: 500_000, Status: SearchFloatWithdrawalDone, Id: "a"},
		{Key: "key-c", Amount: 10_000, Status: SearchFloatWithdrawalFailed, Id: "c"},
		{Key: "key-e", Amount: 2_000_001, Status: SearchFloatWithdrawalPending, Id: "e"},
	}
	if len(withdrawals) != len(want) || prime.lists != 3 {
		t.Fatalf("listed %d withdrawals over %d pages, want %d over 3", len(withdrawals), prime.lists, len(want))
	}
	for i := range want {
		if *withdrawals[i] != want[i] {
			t.Fatalf("withdrawal %d listed as %+v, want %+v", i, withdrawals[i], want[i])
		}
	}
	funder.settings.FloatFunderPageMaxCount = 2
	if _, err := funder.Withdrawals(t.Context(), time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ErrSearchFloatFunder) {
		t.Fatalf("a listing past its pages answered %v", err)
	}
}

// Amounts in the token's decimals both ways.
func TestSearchFloatDecimals(t *testing.T) {
	for amount, text := range map[uint64]string{0: "0.000000", 1: "0.000001", 10_000: "0.010000", 30_000_000: "30.000000", 1_234_567: "1.234567"} {
		if got := searchFloatDecimal(amount); got != text {
			t.Errorf("%d formatted as %s, want %s", amount, got, text)
		}
		if parsed, err := searchFloatParseDecimal(text); err != nil || parsed != amount {
			t.Errorf("%s parsed as %d, %v", text, parsed, err)
		}
	}
	for _, text := range []string{"", ".5", "1.0000001", "1e3", "0x10", "1.2.3", "18446744073709.551616"} {
		if _, err := searchFloatParseDecimal(text); err == nil {
			t.Errorf("%q parsed", text)
		}
	}
}

// The credentials' file: read where whole; refused where missing, malformed, lacking a credential or naming a portfolio
// or wallet that is no id, the error naming the file and never a byte of it; and the signer builds its funder from it
// where the host gives an egress and no funder of its own.
func TestSearchFloatCoinbaseCredentials(t *testing.T) {
	settings := DefaultSearchSignerSettings()
	clock := sidecartest.NewFakeClock(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	files := map[string]string{
		"missing":      "",
		"not yaml":     "access_key: [",
		"unknown":      string(testPrimeFile()) + "extra: one\n",
		"no key":       strings.Replace(string(testPrimeFile()), "signing_key: "+testPrimeSigningKey, "signing_key: ''", 1),
		"path in id":   strings.Replace(string(testPrimeFile()), "portfolio_id: "+testPrimePortfolioId, "portfolio_id: ../other", 1),
		"query in id":  strings.Replace(string(testPrimeFile()), "wallet_id: "+testPrimeWalletId, "wallet_id: 'w?x=1'", 1),
		"past a bound": string(testPrimeFile()) + "# " + strings.Repeat("x", 16*1024) + "\n",
	}
	for name, content := range files {
		_, err := newCoinbaseSearchFloatFunder(func(file string) ([]byte, error) {
			if name == "missing" {
				return nil, errors.New("no such file")
			}
			return []byte(content), nil
		}, http.DefaultClient, clock, settings)
		if err == nil {
			t.Fatalf("a credentials' file %s was taken", name)
		}
		if strings.Contains(err.Error(), testPrimeSigningKey) || strings.Contains(err.Error(), testPrimePassphrase) {
			t.Fatalf("an error quoted a credential: %v", err)
		}
	}
	if _, err := newCoinbaseSearchFloatFunder(func(file string) ([]byte, error) { return testPrimeFile(), nil }, nil, clock, settings); err == nil {
		t.Fatal("a funder with no egress was built")
	}

	world := newTestSearchSignerWorld(t, nil)
	host := &SearchSignerHost{
		SecretFile: func(name string) ([]byte, error) {
			if name != SearchSignerRefillFileName {
				return nil, errors.New("no such file")
			}
			return testPrimeFile(), nil
		},
		Egress: http.DefaultClient,
	}
	if _, ok := newSearchSignerFloat(world.signer, host, world.metrics).funder.(*coinbaseSearchFloatFunder); !ok {
		t.Fatal("the signer built no Coinbase funder from its vault file")
	}
	if funder := newSearchSignerFloat(world.signer, &SearchSignerHost{SecretFile: host.SecretFile}, world.metrics).funder; funder != nil {
		t.Fatal("a funder was built with no egress")
	}
}
