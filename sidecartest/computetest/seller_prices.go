//go:build !js

// computetest.FakeSellerPrices (CTEST-M15-01; TEE-7, TEE-8, TEE-9; DESIGN-COMPUTE §6.6.1, D-TEE-9): a TEE seller's own
// prices, which a device holds a catalog's claim to before it lets a price move a run: the list its host serves, reached
// over the device's TLS, and a price the seller signed.
//
//	list    GET <host>/prices: {"seller", "as_of_ms", "models": [{"provider_model_id", "tiers": [InferOfferTier, ...]}]},
//	        the tiers in force at this moment on the clock. PinList names it in the policy's line
//	signed  the same document for the models given, whatever the list says, and an Ed25519 signature under the seller's
//	        key (Signed). PinKey names the key in the policy's line, which takes a list or a key and never both;
//	        VerifyFakeSellerPrices holds a signed document to it
//
// The document's shape is this fake's own: the policy pins where a list is and whose signature counts, and no build reads
// either yet (sidecar.inferTeeSellerChoice takes the read as a function), so no format exists to follow. When one is
// settled, change it here.
//
//	hours   a tier may hold only between two hours of the UTC day (TEE-9's dearer morning)
//	cut     FakeEvidenceNet.SetUnreachable, or SetFailing for a 503
//
// Safe for concurrent use.

package computetest

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

var (
	// A model the seller publishes no price of.
	ErrFakeSellerPriceUnknown = errors.New("computetest: the seller publishes no such price")
	// A signed price that does not verify, or is another seller's.
	ErrFakeSellerPriceSignature = errors.New("computetest: the seller's signed price does not verify")
)

// Where the list stands on its host.
const fakeSellerPricesPath = "/prices"

// One offer of a model.
type FakeSellerTier struct {
	Tier sidecar.InferOfferTier
	// The hours of the UTC day it holds between, FromHour included and UntilHour not; both 0 for the whole day. Hours
	// may run past midnight (22 to 6).
	FromHour  int
	UntilHour int
}

func (self *FakeSellerTier) holds(hour int) bool {
	switch {
	case self.FromHour == self.UntilHour:
		return true
	case self.FromHour < self.UntilHour:
		return self.FromHour <= hour && hour < self.UntilHour
	}
	return self.FromHour <= hour || hour < self.UntilHour
}

// One model's tiers in a document.
type FakeSellerModelPrice struct {
	ProviderModelId string                   `json:"provider_model_id"`
	Tiers           []sidecar.InferOfferTier `json:"tiers"`
}

// The document a list serves and a seller signs.
type FakeSellerPriceDocument struct {
	Seller string                  `json:"seller"`
	AsOfMs int64                   `json:"as_of_ms"`
	Models []*FakeSellerModelPrice `json:"models"`
}

// The tier of modelId named name, or why there is none.
func (self *FakeSellerPriceDocument) Tier(modelId string, name string) (sidecar.InferOfferTier, error) {
	for _, model := range self.Models {
		if model.ProviderModelId != modelId {
			continue
		}
		for _, tier := range model.Tiers {
			if tier.Name == name {
				return tier, nil
			}
		}
	}
	return sidecar.InferOfferTier{}, fmt.Errorf("%w: the %s tier of %q", ErrFakeSellerPriceUnknown, name, modelId)
}

// One read of the list.
type FakeSellerPriceRead struct {
	At     time.Time
	Status int
}

// See the file header.
type FakeSellerPrices struct {
	service *FakeTeeService
	host    string
	key     ed25519.PrivateKey

	stateLock  sync.Mutex
	modelTiers map[string][]*FakeSellerTier
	reads      []*FakeSellerPriceRead
	failing    bool
}

// Publishes the provider's prices at host, empty for prices.<slug>.example: each model at first at the prices it bills.
func (self *FakeTeeService) ServePrices(host string) *FakeSellerPrices {
	if host == "" {
		host = "prices." + self.slug + ".example"
	}
	prices := &FakeSellerPrices{
		service: self, host: strings.ToLower(host), modelTiers: map[string][]*FakeSellerTier{},
		key: ed25519.NewKeyFromSeed(fakeBytes(self.seed, "seller price key", ed25519.SeedSize)),
	}
	self.stateLock.Lock()
	for _, model := range self.models {
		prices.modelTiers[model.Model.ModelId] = []*FakeSellerTier{{Tier: sidecar.InferOfferTier{
			Name: "interactive", InputNanoUsdPerMillion: model.Model.InputMicroUsdPerMillion * 1000,
			OutputNanoUsdPerMillion:      model.Model.OutputMicroUsdPerMillion * 1000,
			CachedInputNanoUsdPerMillion: model.Model.CachedInputMicroUsdPerMillion * 1000,
		}}}
	}
	self.stateLock.Unlock()
	self.provider.https.handle(prices.host, http.HandlerFunc(prices.serve))
	return prices
}

// The list's host.
func (self *FakeSellerPrices) Host() string {
	return self.host
}

// Names the list in the provider's line, in place of any price source it had. Only a policy signer whose
// SellerPolicySignable is set signs such a line.
func (self *FakeSellerPrices) PinList(line *sidecar.ComputePolicyProvider) {
	line.PriceList = &sidecar.ComputePolicyTeeEndpoint{Host: self.host, Path: fakeSellerPricesPath}
	line.PriceKey = ""
}

// Names the seller's signing key there instead.
func (self *FakeSellerPrices) PinKey(line *sidecar.ComputePolicyProvider) {
	line.PriceList = nil
	line.PriceKey = hex.EncodeToString(self.key.Public().(ed25519.PublicKey))
}

// The model's offers from now on, in place of those before; none withdraws it.
func (self *FakeSellerPrices) SetTiers(modelId string, tiers ...*FakeSellerTier) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.modelTiers[modelId] = tiers
}

// Makes the list answer 503, or answer again.
func (self *FakeSellerPrices) SetFailing(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failing = failing
}

// Every read of the list, oldest first.
func (self *FakeSellerPrices) Reads() []*FakeSellerPriceRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*FakeSellerPriceRead{}, self.reads...)
}

// What the seller asks now: the document its list serves, its models in the order of their ids.
func (self *FakeSellerPrices) Document() *FakeSellerPriceDocument {
	now := self.service.clock.Now().UTC()
	document := &FakeSellerPriceDocument{Seller: self.service.slug, AsOfMs: now.UnixMilli(), Models: []*FakeSellerModelPrice{}}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, modelId := range slices.Sorted(maps.Keys(self.modelTiers)) {
		price := &FakeSellerModelPrice{ProviderModelId: modelId, Tiers: []sidecar.InferOfferTier{}}
		for _, tier := range self.modelTiers[modelId] {
			if tier.holds(now.Hour()) {
				price.Tiers = append(price.Tiers, tier.Tier)
			}
		}
		if 0 < len(price.Tiers) {
			document.Models = append(document.Models, price)
		}
	}
	return document
}

// models' prices as the seller signs them, whatever its list says: the document's bytes and its signature.
func (self *FakeSellerPrices) Signed(models ...*FakeSellerModelPrice) ([]byte, []byte, error) {
	document, err := json.Marshal(&FakeSellerPriceDocument{Seller: self.service.slug, AsOfMs: self.service.clock.Now().UnixMilli(), Models: models})
	if err != nil {
		return nil, nil, err
	}
	return document, ed25519.Sign(self.key, document), nil
}

// A signed document held to the key line pins and to the line's provider.
func VerifyFakeSellerPrices(line *sidecar.ComputePolicyProvider, document []byte, signature []byte) (*FakeSellerPriceDocument, error) {
	key, err := hex.DecodeString(line.PriceKey)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, document, signature) {
		return nil, ErrFakeSellerPriceSignature
	}
	prices := &FakeSellerPriceDocument{}
	if err := json.Unmarshal(document, prices); err != nil || prices.Seller != line.Id {
		return nil, fmt.Errorf("%w: it is not %q's", ErrFakeSellerPriceSignature, line.Id)
	}
	return prices, nil
}

func (self *FakeSellerPrices) serve(writer http.ResponseWriter, request *http.Request) {
	status := http.StatusOK
	self.stateLock.Lock()
	switch {
	case self.failing:
		status = http.StatusServiceUnavailable
	case request.Method != http.MethodGet || request.URL.Path != fakeSellerPricesPath:
		status = http.StatusNotFound
	}
	self.reads = append(self.reads, &FakeSellerPriceRead{At: self.service.clock.Now(), Status: status})
	self.stateLock.Unlock()
	if status != http.StatusOK {
		fakeTeeWriteJson(writer, status, map[string]string{"error": http.StatusText(status)})
		return
	}
	fakeTeeWriteJson(writer, http.StatusOK, self.Document())
}
