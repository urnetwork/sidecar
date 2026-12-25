// coinbaseSearchFloatFunder, the float's funder in production (DESIGN-COMPUTE §21.5's The payer key, §21.8's Paying
// Parallel, §10.4's treasury at Coinbase Prime, Q-GAMMA-1; SRCH-M13-06): USDC withdrawals on Base from the treasury's
// Prime wallet to the payer address, which the portfolio's address book and policies whitelist as the one address the
// wallet may send to, over Prime's documented REST API at FloatFunderUrl:
//
//	withdraw  POST /v1/portfolios/{portfolio_id}/wallets/{wallet_id}/withdrawals: the amount as a decimal string,
//	          destination_type DESTINATION_BLOCKCHAIN, the refill window's idempotency_key, currency_symbol USDC and
//	          blockchain_address {address, network {id, type}}
//	list      GET /v1/portfolios/{portfolio_id}/wallets/{wallet_id}/transactions?types=WITHDRAWAL&start_time=..., paged
//	          by its cursor at most FloatFunderPageMaxCount pages: each withdrawal with its idempotency_key, amount and
//	          status
//
// Each request is signed as Prime asks: X-CB-ACCESS-KEY, X-CB-ACCESS-PASSPHRASE, X-CB-ACCESS-TIMESTAMP (Unix seconds
// on the signer's clock) and X-CB-ACCESS-SIGNATURE, the base64 HMAC-SHA256, under the signing key, of the timestamp,
// the method, the request's path and its body. A create whose answer is lost or refused (Prime refusing a key already
// used among the reasons) is looked up by its key in the listing before the funder answers, so a caller never asks
// twice; a withdrawal is refused before any request where its network is not FloatFunderChain, so a policy on a test
// chain withdraws nothing on Base. The address it goes to is the request's, the payer's, which the account's whitelist
// holds it to besides.
//
// The credentials come from the block's vault file searchsigner-refill.yml through the host: access_key, passphrase,
// signing_key, portfolio_id and wallet_id. The passphrase and the signing key are hooked and never logged, and no error
// carries a credential, a URL or a byte of an answer.
//
// Drafted against Prime's documentation, unverified against the live API (compute-plan-adapters-before-commitment):
// the network object's place in the request, the signed path's form (here the path without its query), the listing's
// filters and the statuses' names are what G-SRCH-parallel's staging run settles. Safe for concurrent use.

package searchsigner

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar"
)

// The block's vault file the funder's credentials are read from, and the kinds the privacy harness scans them under:
// identifiers.
const (
	SearchSignerRefillFileName             = "searchsigner-refill.yml"
	searchSignerRefillKeySecretKind        = "searchsigner_refill_signing_key"
	searchSignerRefillPassphraseSecretKind = "searchsigner_refill_passphrase"
)

// Prime's API: its headers, paths, the fields' fixed values and the statuses, identifiers of its format; and USDC's 6
// decimals, a fact of the token.
const (
	coinbaseSearchFloatKeyHeader        = "X-CB-ACCESS-KEY"
	coinbaseSearchFloatPassphraseHeader = "X-CB-ACCESS-PASSPHRASE"
	coinbaseSearchFloatTimestampHeader  = "X-CB-ACCESS-TIMESTAMP"
	coinbaseSearchFloatSignatureHeader  = "X-CB-ACCESS-SIGNATURE"

	coinbaseSearchFloatWithdrawalsPath  = "/v1/portfolios/%s/wallets/%s/withdrawals"
	coinbaseSearchFloatTransactionsPath = "/v1/portfolios/%s/wallets/%s/transactions"

	coinbaseSearchFloatDestinationType = "DESTINATION_BLOCKCHAIN"
	coinbaseSearchFloatSymbol          = "USDC"
	coinbaseSearchFloatWithdrawalType  = "WITHDRAWAL"

	coinbaseSearchFloatStatusDone      = "TRANSACTION_DONE"
	coinbaseSearchFloatStatusCancelled = "TRANSACTION_CANCELLED"
	coinbaseSearchFloatStatusRejected  = "TRANSACTION_REJECTED"
	coinbaseSearchFloatStatusFailed    = "TRANSACTION_FAILED"
	coinbaseSearchFloatStatusExpired   = "TRANSACTION_EXPIRED"

	searchFloatUsdcDecimals = 6
)

// A portfolio's or a wallet's id: what Prime's ids hold, and nothing that could leave the path it is put in.
var coinbaseSearchFloatIdPattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// The credentials' vault file.
type coinbaseSearchFloatFile struct {
	AccessKey   string `yaml:"access_key"`
	Passphrase  string `yaml:"passphrase"`
	SigningKey  string `yaml:"signing_key"`
	PortfolioId string `yaml:"portfolio_id"`
	WalletId    string `yaml:"wallet_id"`
}

// The funder. See the file header.
type coinbaseSearchFloatFunder struct {
	base        *url.URL
	client      *http.Client
	clock       sidecar.Clock
	settings    *SearchSignerSettings
	accessKey   string
	passphrase  string
	signingKey  []byte
	portfolioId string
	walletId    string
}

// An error for a funder URL no withdrawal could go to: not https, or with a path, query or fragment of its own.
func validateSearchFloatFunderUrl(rawUrl string) error {
	parsed, err := url.Parse(rawUrl)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.User != nil {
		return errors.New("searchsigner: the funder's URL is no https origin")
	}
	return nil
}

// The funder from the block's vault file, reached through client under settings. An error names the file and what it
// lacks, never a byte of it.
func newCoinbaseSearchFloatFunder(secretFile func(name string) ([]byte, error), client *http.Client, clock sidecar.Clock, settings *SearchSignerSettings) (*coinbaseSearchFloatFunder, error) {
	if secretFile == nil {
		return nil, errors.New("searchsigner: this block reads no secret files")
	}
	if client == nil {
		return nil, errors.New("searchsigner: the funder has no egress")
	}
	if err := validateSearchFloatFunderUrl(settings.FloatFunderUrl); err != nil {
		return nil, err
	}
	data, err := secretFile(SearchSignerRefillFileName)
	if err != nil {
		return nil, fmt.Errorf("searchsigner: %s does not read", SearchSignerRefillFileName)
	}
	defer clear(data)
	if settings.FloatFunderFileMaxByteCount < len(data) {
		return nil, fmt.Errorf("searchsigner: %s is longer than %d bytes", SearchSignerRefillFileName, settings.FloatFunderFileMaxByteCount)
	}
	file := &coinbaseSearchFloatFile{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); err != nil {
		return nil, fmt.Errorf("searchsigner: %s is not the credentials' mapping", SearchSignerRefillFileName)
	}
	switch {
	case file.AccessKey == "" || file.Passphrase == "" || file.SigningKey == "":
		return nil, fmt.Errorf("searchsigner: %s lacks a credential", SearchSignerRefillFileName)
	case !coinbaseSearchFloatIdPattern.MatchString(file.PortfolioId) || !coinbaseSearchFloatIdPattern.MatchString(file.WalletId):
		return nil, fmt.Errorf("searchsigner: %s's portfolio or wallet is no id", SearchSignerRefillFileName)
	}
	testHookSecret(searchSignerRefillPassphraseSecretKind, []byte(file.Passphrase))
	testHookSecret(searchSignerRefillKeySecretKind, []byte(file.SigningKey))
	base, _ := url.Parse(settings.FloatFunderUrl)
	return &coinbaseSearchFloatFunder{
		base:        base,
		client:      sidecar.HttpClientWithoutRedirects(client),
		clock:       clock,
		settings:    settings,
		accessKey:   file.AccessKey,
		passphrase:  file.Passphrase,
		signingKey:  []byte(file.SigningKey),
		portfolioId: file.PortfolioId,
		walletId:    file.WalletId,
	}, nil
}

// An error of the funder's, naming what failed alone.
func coinbaseSearchFloatFail(what string) error {
	return fmt.Errorf("%w: %s", ErrSearchFloatFunder, what)
}

// One signed request: the answer's body within FloatFunderAnswerMaxByteCount, and its status.
func (self *coinbaseSearchFloatFunder) call(ctx context.Context, method string, path string, query url.Values, body []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.FloatFunderCallTimeout)
	defer cancel()
	target := *self.base
	target.Path = path
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, coinbaseSearchFloatFail("no request")
	}
	timestamp := strconv.FormatInt(self.clock.Now().Unix(), 10)
	mac := hmac.New(sha256.New, self.signingKey)
	mac.Write([]byte(timestamp + method + path))
	mac.Write(body)
	request.Header.Set(coinbaseSearchFloatKeyHeader, self.accessKey)
	request.Header.Set(coinbaseSearchFloatPassphraseHeader, self.passphrase)
	request.Header.Set(coinbaseSearchFloatTimestampHeader, timestamp)
	request.Header.Set(coinbaseSearchFloatSignatureHeader, base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := self.client.Do(request)
	if err != nil {
		return 0, nil, coinbaseSearchFloatFail("unreachable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, self.settings.FloatFunderAnswerMaxByteCount+1))
	if err != nil {
		return 0, nil, coinbaseSearchFloatFail("the answer did not arrive")
	}
	if self.settings.FloatFunderAnswerMaxByteCount < int64(len(data)) {
		return 0, nil, coinbaseSearchFloatFail("an answer past its bound")
	}
	return response.StatusCode, data, nil
}

// amount, in the asset's units, as Prime's decimal string.
func searchFloatDecimal(amount uint64) string {
	scale := uint64(1)
	for range searchFloatUsdcDecimals {
		scale *= 10
	}
	return fmt.Sprintf("%d.%0*d", amount/scale, searchFloatUsdcDecimals, amount%scale)
}

// A decimal string as the asset's units: digits, at most one point, at most the token's decimals after it but zeros, a
// leading minus taken as the magnitude Prime may sign an outflow with.
func searchFloatParseDecimal(value string) (uint64, error) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "-")
	whole, fraction, _ := strings.Cut(value, ".")
	fraction = strings.TrimRight(fraction, "0")
	if whole == "" || searchFloatUsdcDecimals < len(fraction) || strings.Trim(whole+fraction, "0123456789") != "" {
		return 0, coinbaseSearchFloatFail("an amount that is not a decimal of the token's")
	}
	fraction += strings.Repeat("0", searchFloatUsdcDecimals-len(fraction))
	units, err := strconv.ParseUint(whole+fraction, 10, 64)
	if err != nil {
		return 0, coinbaseSearchFloatFail("an amount past 64 bits")
	}
	return units, nil
}

// The create's body.
type coinbaseSearchFloatWithdrawRequest struct {
	Amount            string                                `json:"amount"`
	DestinationType   string                                `json:"destination_type"`
	IdempotencyKey    string                                `json:"idempotency_key"`
	CurrencySymbol    string                                `json:"currency_symbol"`
	BlockchainAddress *coinbaseSearchFloatBlockchainAddress `json:"blockchain_address"`
}

type coinbaseSearchFloatBlockchainAddress struct {
	Address string                      `json:"address"`
	Network *coinbaseSearchFloatNetwork `json:"network"`
}

type coinbaseSearchFloatNetwork struct {
	Id   string `json:"id"`
	Type string `json:"type"`
}

// The create's answer, the field the funder keeps.
type coinbaseSearchFloatWithdrawResponse struct {
	TransactionId string `json:"transaction_id"`
}

// See SearchFloatFunder: refused unasked for another chain; a create that does not answer as created is looked up by
// its key before the funder answers.
func (self *coinbaseSearchFloatFunder) Withdraw(ctx context.Context, request *SearchFloatWithdrawal) (*SearchFloatWithdrawalState, error) {
	if request == nil || request.Amount == 0 || request.Key == "" {
		return nil, coinbaseSearchFloatFail("no withdrawal to ask")
	}
	if request.Network != self.settings.FloatFunderChain {
		return nil, coinbaseSearchFloatFail("a withdrawal on another chain than the funder's")
	}
	body, err := json.Marshal(&coinbaseSearchFloatWithdrawRequest{
		Amount:          searchFloatDecimal(request.Amount),
		DestinationType: coinbaseSearchFloatDestinationType,
		IdempotencyKey:  request.Key,
		CurrencySymbol:  coinbaseSearchFloatSymbol,
		BlockchainAddress: &coinbaseSearchFloatBlockchainAddress{
			Address: request.To.ChecksumHex(),
			Network: &coinbaseSearchFloatNetwork{Id: self.settings.FloatFunderNetworkId, Type: self.settings.FloatFunderNetworkType},
		},
	})
	if err != nil {
		return nil, coinbaseSearchFloatFail("the withdrawal does not encode")
	}
	asked := self.clock.Now()
	status, data, callErr := self.call(ctx, http.MethodPost, fmt.Sprintf(coinbaseSearchFloatWithdrawalsPath, self.portfolioId, self.walletId), url.Values{}, body)
	if callErr == nil && 200 <= status && status < 300 {
		response := &coinbaseSearchFloatWithdrawResponse{}
		if err := json.Unmarshal(data, response); err == nil {
			return &SearchFloatWithdrawalState{Key: request.Key, Amount: request.Amount, Status: SearchFloatWithdrawalPending, Id: response.TransactionId}, nil
		}
	}
	// lost, refused or unreadable: what Prime made under the key, if anything, is in the listing
	withdrawals, err := self.Withdrawals(ctx, asked.Add(-self.settings.FloatInterval))
	if err != nil {
		return nil, err
	}
	for _, withdrawal := range withdrawals {
		if withdrawal.Key == request.Key {
			return withdrawal, nil
		}
	}
	if callErr != nil {
		return nil, callErr
	}
	return nil, coinbaseSearchFloatFail("the withdrawal was refused with " + strconv.Itoa(status))
}

// One page of the listing.
type coinbaseSearchFloatTransactions struct {
	Transactions []*coinbaseSearchFloatTransaction `json:"transactions"`
	Pagination   *struct {
		NextCursor string `json:"next_cursor"`
		HasNext    bool   `json:"has_next"`
	} `json:"pagination"`
}

// One transaction, the fields the funder reads.
type coinbaseSearchFloatTransaction struct {
	Id             string `json:"id"`
	Type           string `json:"type"`
	Status         string `json:"status"`
	Symbol         string `json:"symbol"`
	Amount         string `json:"amount"`
	IdempotencyKey string `json:"idempotency_key"`
}

// A transaction's status as the float reads it.
func coinbaseSearchFloatStatus(status string) SearchFloatWithdrawalStatus {
	switch status {
	case coinbaseSearchFloatStatusDone:
		return SearchFloatWithdrawalDone
	case coinbaseSearchFloatStatusCancelled, coinbaseSearchFloatStatusRejected, coinbaseSearchFloatStatusFailed, coinbaseSearchFloatStatusExpired:
		return SearchFloatWithdrawalFailed
	}
	return SearchFloatWithdrawalPending
}

// See SearchFloatFunder: the wallet's USDC withdrawals since since, each page read whole or the listing fails.
func (self *coinbaseSearchFloatFunder) Withdrawals(ctx context.Context, since time.Time) ([]*SearchFloatWithdrawalState, error) {
	withdrawals := []*SearchFloatWithdrawalState{}
	cursor := ""
	for page := 0; ; page += 1 {
		if self.settings.FloatFunderPageMaxCount <= page {
			return nil, coinbaseSearchFloatFail("a listing past its pages")
		}
		query := url.Values{}
		query.Set("types", coinbaseSearchFloatWithdrawalType)
		query.Set("start_time", since.UTC().Format(time.RFC3339))
		query.Set("limit", strconv.Itoa(self.settings.FloatFunderPageLimit))
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		status, data, err := self.call(ctx, http.MethodGet, fmt.Sprintf(coinbaseSearchFloatTransactionsPath, self.portfolioId, self.walletId), query, nil)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, coinbaseSearchFloatFail("the listing answered " + strconv.Itoa(status))
		}
		answer := &coinbaseSearchFloatTransactions{}
		if err := json.Unmarshal(data, answer); err != nil {
			return nil, coinbaseSearchFloatFail("a listing that does not read")
		}
		for _, transaction := range answer.Transactions {
			if transaction == nil || transaction.Type != coinbaseSearchFloatWithdrawalType || transaction.Symbol != coinbaseSearchFloatSymbol ||
				transaction.IdempotencyKey == "" {
				continue
			}
			amount, err := searchFloatParseDecimal(transaction.Amount)
			if err != nil {
				return nil, err
			}
			withdrawals = append(withdrawals, &SearchFloatWithdrawalState{
				Key:    transaction.IdempotencyKey,
				Amount: amount,
				Status: coinbaseSearchFloatStatus(transaction.Status),
				Id:     transaction.Id,
			})
		}
		if answer.Pagination == nil || !answer.Pagination.HasNext || answer.Pagination.NextCursor == "" {
			return withdrawals, nil
		}
		cursor = answer.Pagination.NextCursor
	}
}

var _ SearchFloatFunder = (*coinbaseSearchFloatFunder)(nil)
