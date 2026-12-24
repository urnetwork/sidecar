// What the server halves of the providers without a TEE share (DESIGN-COMPUTE §4.6, §5.4, §6.6, §10.4; R-PROV-7,
// D-PROV-4, D-PROV-5; PROV-M12-02, PROV-M12-03): how engy's and SayGM's adapters (provider_engy.go, provider_saygm.go)
// reach their providers' APIs, and the money units those APIs speak.
//
//   - Every request goes to the API host the newest verified policy's direct line pins for the provider, and nowhere
//     else (§5.4): no policy, or no direct entry for the provider, reaches nothing. A redirect is followed nowhere,
//     and each answer is read no further than its bound.
//   - A public read is a plain GET (a model list, engy's balance). A read under URnetwork's account is a GET signed
//     by btauth/1 under the provider's spending hotkey K_P through GAMMA's signer (ComputeHotkeySigner): the eight
//     lines over GET, the path and query exactly as sent, the empty body's SHA-256, a nonce in Unix nanoseconds from the
//     adapter's clock, K_P and the policy's receiver hotkey, as the broker signs a device's call (broker_btauth.go).
//     The nonces one adapter signs rise strictly, so two of its reads in one nanosecond never replay one another at
//     the provider. With no signer, every signed read is refused.
//   - A price a provider writes in decimal dollars per million tokens is read exactly into nano-USD, never through a
//     float, and a provider's dollars become its nano-gamma at the gamma's value as its gate recorded it, rounded up
//     so no price or charge reads smaller than the provider's.
//
// The requests' paths and query names are each provider's documented API (its file says which), unverified against
// the live provider (QD-1233). A reach is safe for concurrent use: its nonce is kept under stateLock, and nothing else
// changes.

package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The scheme every direct provider's API is reached over.
const computeDirectProviderScheme = "https"

// The bounds a direct provider's server half reads its provider's answers within.
type ComputeDirectProviderSettings struct {
	// The largest model list a catalog read takes, in bytes: 8 MiB, past a list of the registry's 1024 models at a few
	// kilobytes each. A larger answer refuses the read, its last stored read standing (§4.7). It must be positive.
	CatalogAnswerMaxByteCount int
	// The largest usage lookup or balance answer, in bytes: 64 KiB, past any one record. A larger answer is refused, so
	// the lookup reads as failing. It must be positive.
	RecordAnswerMaxByteCount int
	// The most receipt keys a provider's section of compute-providers.yml may list: 16, room for each key engy has
	// rotated through while its receipts may still settle. More refuses every receipt. It must be positive.
	ReceiptKeyMaxCount int
}

// The defaults, the only place one is set.
func DefaultComputeDirectProviderSettings() *ComputeDirectProviderSettings {
	return &ComputeDirectProviderSettings{
		CatalogAnswerMaxByteCount: 8 * 1024 * 1024,
		RecordAnswerMaxByteCount:  64 * 1024,
		ReceiptKeyMaxCount:        16,
	}
}

// An error for settings no adapter may run under: a bound not positive.
func (self *ComputeDirectProviderSettings) Validate() error {
	if self == nil || self.CatalogAnswerMaxByteCount <= 0 || self.RecordAnswerMaxByteCount <= 0 || self.ReceiptKeyMaxCount <= 0 {
		return errors.New("direct provider: every bound must be positive")
	}
	return nil
}

// What a direct provider's read refuses.
var errComputeDirectProvider = errors.New("direct provider read refused")

// One provider's reach. See the file header.
type computeDirectProviderReach struct {
	id         ComputeProviderId
	args       *ComputeProviderArgs
	httpClient *http.Client

	stateLock sync.Mutex
	// the last nonce a signed read took
	lastNonce int64
}

// The reach of args' provider: its client the args', following no redirect.
func newComputeDirectProviderReach(args *ComputeProviderArgs) *computeDirectProviderReach {
	httpClient := &http.Client{}
	if args.HttpClient != nil {
		copied := *args.HttpClient
		httpClient = &copied
	}
	httpClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &computeDirectProviderReach{id: args.Id, args: args, httpClient: httpClient}
}

// The policy's direct entry for the provider: refused where there is no verified policy, it lists no direct entry for
// the provider, or the entry names no host or receiver.
func (self *computeDirectProviderReach) policyDirect() (*sidecar.ComputePolicyDirect, error) {
	var policy *sidecar.ComputePolicy
	if self.args.Policy != nil {
		policy = self.args.Policy()
	}
	if policy == nil {
		return nil, fmt.Errorf("%w: %s: no verified compute policy, so no host to reach", errComputeDirectProvider, self.id)
	}
	direct := policy.DirectProvider(string(self.id))
	if direct == nil || direct.ApiHost == "" || direct.ReceiverHotkey == "" {
		return nil, fmt.Errorf("%w: %s: the policy's direct line pins no host and receiver for it", errComputeDirectProvider, self.id)
	}
	return direct, nil
}

// The next nonce a signed read takes: the clock's now in Unix nanoseconds, or one past the last, whichever is later.
func (self *computeDirectProviderReach) nextNonce() int64 {
	now := self.args.Clock.Now().UnixNano()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	nonce := max(now, self.lastNonce+1)
	self.lastNonce = nonce
	return nonce
}

// One answer of the provider's.
type computeDirectAnswer struct {
	status int
	body   []byte
}

// GET path with query at the policy's host, btauth/1-signed under K_P where signed, its answer read up to
// maxByteCount: the answer, or why the request could not be made or the answer not read.
func (self *computeDirectProviderReach) get(ctx context.Context, path string, query url.Values, signed bool, maxByteCount int) (*computeDirectAnswer, error) {
	direct, err := self.policyDirect()
	if err != nil {
		return nil, err
	}
	target := &url.URL{Scheme: computeDirectProviderScheme, Host: direct.ApiHost, Path: path, RawQuery: query.Encode()}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: a request that does not form", errComputeDirectProvider, self.id)
	}
	if request.URL.Host != direct.ApiHost || request.URL.RequestURI() != target.RequestURI() {
		return nil, fmt.Errorf("%w: %s: the request does not go where the policy pins", errComputeDirectProvider, self.id)
	}
	if signed {
		if err := self.sign(ctx, request, direct); err != nil {
			return nil, err
		}
	}
	response, err := self.httpClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// never the transport's text, which names the host and the path
		return nil, fmt.Errorf("%w: %s: the provider did not answer", errComputeDirectProvider, self.id)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxByteCount)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: the answer did not read", errComputeDirectProvider, self.id)
	}
	if maxByteCount < len(body) {
		return nil, fmt.Errorf("%w: %s: an answer past %d bytes", errComputeDirectProvider, self.id, maxByteCount)
	}
	return &computeDirectAnswer{status: response.StatusCode, body: body}, nil
}

// Sets request's six btauth/1 headers, signed under K_P for the policy's receiver (see the file header).
func (self *computeDirectProviderReach) sign(ctx context.Context, request *http.Request, direct *sidecar.ComputePolicyDirect) error {
	signer := self.args.HotkeySigner
	if signer == nil {
		return fmt.Errorf("%w: %s: no K_P signer, so no read under URnetwork's account", errComputeDirectProvider, self.id)
	}
	hotkey, err := signer.Hotkey(self.id)
	if err != nil || hotkey == nil || !slices.Contains(computeBtauthSchemes, hotkey.Scheme) || !computeBtauthLineText(hotkey.Ss58) {
		return fmt.Errorf("%w: %s: no K_P whose scheme btauth/1 names", errComputeDirectProvider, self.id)
	}
	emptySha256 := sha256.Sum256(nil)
	nonce := self.nextNonce()
	message, err := computeBtauthMessage(hotkey.Scheme, request.Method, request.URL.RequestURI(), emptySha256[:], nonce, hotkey.Ss58, direct.ReceiverHotkey)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errComputeDirectProvider, self.id, err)
	}
	signature, err := signer.SignBtauth(ctx, self.id, message, nil)
	if err != nil {
		return fmt.Errorf("%w: %s: K_P's signer refused the read", errComputeDirectProvider, self.id)
	}
	signed, err := computeBtauthHeaders(hotkey, direct.ReceiverHotkey, nonce, signature)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errComputeDirectProvider, self.id, err)
	}
	request.Header.Set(ComputeBtauthHeaderVersion, signed.version)
	request.Header.Set(ComputeBtauthHeaderHotkey, signed.hotkey)
	request.Header.Set(ComputeBtauthHeaderReceiver, signed.receiver)
	request.Header.Set(ComputeBtauthHeaderNonce, strconv.FormatInt(signed.nonce, 10))
	if signed.crypto != "" {
		request.Header.Set(ComputeBtauthHeaderCrypto, signed.crypto)
	}
	request.Header.Set(ComputeBtauthHeaderSignature, signed.signature)
	return nil
}

// Decodes an answer's JSON body into value: refused where the status is not 200 or the body not the JSON value is.
func (self *computeDirectProviderReach) decode(answer *computeDirectAnswer, value any) error {
	if answer.status != http.StatusOK {
		return fmt.Errorf("%w: %s: the provider answered %d", errComputeDirectProvider, self.id, answer.status)
	}
	decoder := json.NewDecoder(bytes.NewReader(answer.body))
	decoder.UseNumber()
	if err := decoder.Decode(value); err != nil {
		return fmt.Errorf("%w: %s: an answer that is not the documented JSON", errComputeDirectProvider, self.id)
	}
	return nil
}

// A decimal amount of dollars a provider writes, as a JSON string ("0.06") or a number (0.06), read exactly.
type computeDirectDecimal struct {
	text string
}

// See json.Unmarshaler: the string's text, or the number's.
func (self *computeDirectDecimal) UnmarshalJSON(data []byte) error {
	text := string(data)
	if strings.HasPrefix(text, "\"") {
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
	}
	self.text = strings.TrimSpace(text)
	return nil
}

// The amount in nano-USD: refused where it is negative, has an exponent or more than nine places, or passes int64.
func (self *computeDirectDecimal) nanoUsd() (int64, error) {
	refused := fmt.Errorf("%w: a price that is not a plain decimal of at most nine places", errComputeDirectProvider)
	whole, fraction, _ := strings.Cut(self.text, ".")
	if whole == "" || 9 < len(fraction) || strings.Trim(whole+fraction, "0123456789") != "" {
		return 0, refused
	}
	nano, ok := new(big.Int).SetString(whole+fraction+strings.Repeat("0", 9-len(fraction)), 10)
	if !ok || !nano.IsInt64() {
		return 0, refused
	}
	return nano.Int64(), nil
}

// nanoUsd as nano-gamma at a gamma worth gammaNanoUsd, rounded up: nanoUsd × 10^9 / gammaNanoUsd, the inverse of the
// catalog's computeNanoGammaToNanoUsd. Refused for a negative amount, a gamma of no value, or a result past int64.
func computeDirectNanoGamma(nanoUsd int64, gammaNanoUsd int64) (int64, error) {
	if nanoUsd < 0 || gammaNanoUsd <= 0 {
		return 0, fmt.Errorf("%w: a negative amount or a gamma of no value", errComputeDirectProvider)
	}
	numerator := new(big.Int).Mul(big.NewInt(nanoUsd), big.NewInt(computeNanoGammaPerGamma))
	quotient, remainder := new(big.Int).QuoRem(numerator, big.NewInt(gammaNanoUsd), new(big.Int))
	if remainder.Sign() != 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	if !quotient.IsInt64() {
		return 0, fmt.Errorf("%w: an amount past int64", errComputeDirectProvider)
	}
	return quotient.Int64(), nil
}

// A provider's reasoning words as §6.3's efforts, in §6.3's order, each once: none is off, and a word §6.3 does not
// name is left out.
func computeDirectEfforts(words []string) []sidecar.InferEffort {
	efforts := []sidecar.InferEffort{}
	for _, effort := range computeCatalogEffortOrder {
		if slices.ContainsFunc(words, func(word string) bool {
			word = strings.ToLower(strings.TrimSpace(word))
			return word == string(effort) || (effort == sidecar.InferEffortOff && word == "none")
		}) {
			efforts = append(efforts, effort)
		}
	}
	return efforts
}

// A provider's input modalities as §6.3's, text always among them: a modality §6.3 does not name is left out.
func computeDirectModalities(words []string) []sidecar.InferModality {
	modalities := []sidecar.InferModality{sidecar.InferModalityText}
	for _, word := range words {
		modality := sidecar.InferModality(strings.ToLower(strings.TrimSpace(word)))
		if modality == sidecar.InferModalityImage && !slices.Contains(modalities, modality) {
			modalities = append(modalities, modality)
		}
	}
	return modalities
}

// The usage record a provider's API answers, as one ComputeUsage's counts: tokens in, out with reasoning, cached,
// written to the provider's cache and spent reasoning. The writes are those the provider reports (entry 25 §50.11,
// QD-1884), each priced at its lifetime's write price where the catalog names one and as fresh input where it does
// not; Chat Completions names one lifetime, so none of them is the longer one's.
func computeDirectUsageCounts(usage *sidecar.InferOpenAiUsage, into *ComputeUsage) {
	counts := usage.Counts()
	into.InputTokens = counts.InputTokens
	into.OutputTokens = counts.OutputTokens
	into.CachedInputTokens = counts.CachedTokens
	into.ReasoningTokens = counts.ReasoningTokens
	into.CacheWriteTokens = counts.CacheWriteTokens
	into.CacheWriteLongTokens = min(counts.CacheWriteLongTokens, counts.CacheWriteTokens)
}
