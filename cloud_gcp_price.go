//go:build !ios_extension && !sidecar_http && !sidecar_page

// One Cloud Billing Catalog v1 services.skus.list page. The caller owns fetching pages,
// selecting applicable rates and presenting the estimate. This reader does none of those.
// readCatalog fetches the pages (question storage-plan-cloud-prices, QD-1541: live on GCP, read as a stream), each
// answer's body streamed through the reader and never held whole; selecting a plan's SKUs is not built yet.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Limits may narrow the default budgets. A nonpositive or larger value refuses the page.
type CloudGcpPriceSettings struct {
	// Total response bytes including whitespace. The default admits the 64 MiB probe.
	PageMaxByteCount int64
	// Bytes for one sku or envelope field, including its leading separator and whitespace.
	// Room for regions and price tiers without holding a page in the decoder.
	EntryMaxByteCount int64
}

// Each reader takes its own copy of these local budgets.
func DefaultCloudGcpPriceSettings() *CloudGcpPriceSettings {
	return &CloudGcpPriceSettings{
		PageMaxByteCount:  64 * 1024 * 1024,
		EntryMaxByteCount: 32 * 1024,
	}
}

var (
	ErrCloudGcpPriceLimit = errors.New("invalid or exceeded cloud catalog byte limit")
	ErrCloudGcpPricePage  = errors.New("invalid or incomplete cloud catalog page")
)

// A single resource, with its published classification, regions and price timeline.
type CloudGcpPriceSku struct {
	Name           string
	SkuId          string
	Description    string
	ResourceFamily string
	ResourceGroup  string
	UsageType      string
	ServiceRegions []string
	PricingInfo    []CloudGcpPriceVersion
}

// Published pricing terms at one instant. The usage and base units are distinct.
// Display quantity is presentation metadata and does not rescale a rate.
type CloudGcpPriceVersion struct {
	EffectiveTime            time.Time
	CurrencyConversionRate   json.Number
	UsageUnit                string
	DisplayQuantity          json.Number
	BaseUnit                 string
	BaseUnitConversionFactor json.Number
	AggregationLevel         string
	AggregationInterval      string
	AggregationCount         int32
	TieredRates              []CloudGcpPriceTier
}

// The threshold in usage units, with the exact signed Money pair in its original currency.
type CloudGcpPriceTier struct {
	StartUsageAmount json.Number
	CurrencyCode     string
	Units            int64
	Nanos            int32
}

// Visits one sku at a time and returns the opaque next-page token only at a clean end of input.
// A visitor owns its row. Keep only needed data and discard provisional results on any error,
// including a malformed tail. The caller owns the reader, including cancellation and deadlines.
// A visitor error stops the scan immediately. Input errors never include response or reader text.
func ReadCloudGcpPricePage(input io.Reader, settings *CloudGcpPriceSettings, visit func(CloudGcpPriceSku) error) (string, error) {
	if input == nil || visit == nil {
		return "", ErrCloudGcpPricePage
	}
	defaults := DefaultCloudGcpPriceSettings()
	if settings == nil {
		settings = defaults
	}
	if settings.PageMaxByteCount <= 0 || settings.PageMaxByteCount > defaults.PageMaxByteCount ||
		settings.EntryMaxByteCount <= 0 || settings.EntryMaxByteCount > defaults.EntryMaxByteCount {
		return "", ErrCloudGcpPriceLimit
	}
	page := &cloudGcpPricePage{input: input, settings: *settings}
	page.decoder = json.NewDecoder(page)
	page.decoder.UseNumber()
	page.beginEntry()
	page.expect('{')
	var token string
	var haveSkus, haveToken bool
	for page.err == nil {
		page.beginEntry()
		key := page.next()
		if key == json.Delim('}') {
			break
		}
		switch key {
		case "skus":
			if haveSkus {
				return "", ErrCloudGcpPricePage
			}
			haveSkus = true
			page.expect('[')
			for page.err == nil {
				page.beginEntry()
				if !page.decoder.More() {
					page.expect(']')
					break
				}
				sku := page.sku()
				if page.err == nil {
					if err := visit(sku); err != nil {
						return "", err
					}
				}
			}
		case "nextPageToken":
			if haveToken {
				return "", ErrCloudGcpPricePage
			}
			haveToken = true
			token = page.text()
		default:
			page.fail()
		}
	}
	if page.err != nil {
		return "", page.err
	}
	page.beginEntry()
	_, err := page.decoder.Token()
	if page.overLimit() || page.read > page.stop {
		return "", ErrCloudGcpPriceLimit
	}
	if !haveSkus || err != io.EOF || page.readErr != io.EOF {
		return "", ErrCloudGcpPricePage
	}
	return token, nil
}

// The decoder reads ahead. Account bytes against the last consumed offset, including bytes
// already inside the decoder, before asking for even the next key or array delimiter.
type cloudGcpPricePage struct {
	input    io.Reader
	settings CloudGcpPriceSettings
	decoder  *json.Decoder
	read     int64
	stop     int64
	readErr  error
	err      error
}

// Stop at the tighter limit. Both settings are bounded before the addition.
func (self *cloudGcpPricePage) beginEntry() {
	self.stop = min(self.settings.PageMaxByteCount, self.decoder.InputOffset()+self.settings.EntryMaxByteCount)
}

// Permit one lookahead byte to distinguish an exact fit from an overrun. Keep terminal errors
// returned alongside data, even when the decoder can finish a value from the same read.
func (self *cloudGcpPricePage) Read(p []byte) (int, error) {
	if self.readErr != nil {
		return 0, self.readErr
	}
	remaining := self.stop - self.read + 1
	if remaining <= 0 {
		self.readErr = ErrCloudGcpPriceLimit
		return 0, self.readErr
	}
	n, err := self.input.Read(p[:min(int64(len(p)), remaining)])
	if n == 0 && err == nil {
		err = io.ErrNoProgress
	}
	self.read += int64(n)
	self.readErr = err
	return n, err
}

// A lookahead byte need not belong to this entry, but every byte belongs to the page.
func (self *cloudGcpPricePage) overLimit() bool {
	return self.readErr == ErrCloudGcpPriceLimit || self.read > self.settings.PageMaxByteCount ||
		self.decoder.InputOffset() > self.stop
}

// Preserve the first failure without forwarding untrusted diagnostics.
func (self *cloudGcpPricePage) fail() {
	if self.err == nil {
		self.err = ErrCloudGcpPricePage
	}
}

// Consume one token within the current window.
func (self *cloudGcpPricePage) next() json.Token {
	if self.err != nil {
		return nil
	}
	token, err := self.decoder.Token()
	if self.overLimit() {
		self.err = ErrCloudGcpPriceLimit
	} else if err != nil || token == nil {
		self.fail()
	}
	return token
}

// Check the enclosing object or list.
func (self *cloudGcpPricePage) expect(delimiter json.Delim) {
	if self.next() != delimiter {
		self.fail()
	}
}

// Require a string, rejecting invalid unicode replacements in identifiers and tokens.
func (self *cloudGcpPricePage) text() string {
	value, ok := self.next().(string)
	if !ok || strings.ContainsRune(value, '\ufffd') {
		self.fail()
	}
	return value
}

// Keep the decimal wire spelling. A nonnumeric value must not turn into zero.
func (self *cloudGcpPricePage) number() json.Number {
	value, ok := self.next().(json.Number)
	if !ok {
		self.fail()
	}
	return value
}

// A signed 32-bit integer on the wire.
func (self *cloudGcpPricePage) integer() int32 {
	value, err := strconv.ParseInt(self.number().String(), 10, 32)
	if err != nil {
		self.fail()
	}
	return int32(value)
}

// Keys match exactly and appear once in each object. Skip unneeded fields only inside
// the current bounded sku. The envelope has its own fixed set of keys.
func (self *cloudGcpPricePage) object(field func(string) bool) {
	self.expect('{')
	seen := map[string]bool{}
	for self.err == nil && self.decoder.More() {
		key := self.text()
		if self.err != nil || seen[key] {
			self.fail()
			return
		}
		seen[key] = true
		if !field(key) {
			var ignored json.RawMessage
			err := self.decoder.Decode(&ignored)
			if self.overLimit() {
				self.err = ErrCloudGcpPriceLimit
			} else if err != nil {
				self.fail()
			}
		}
	}
	self.expect('}')
}

// An array inside an entry shares its byte budget, even across several nested arrays.
func (self *cloudGcpPricePage) list(item func()) {
	self.expect('[')
	for self.err == nil && self.decoder.More() {
		item()
	}
	self.expect(']')
}

// Keep the full resource name so equal labels never merge unrelated prices.
func (self *cloudGcpPricePage) sku() CloudGcpPriceSku {
	var sku CloudGcpPriceSku
	self.object(func(key string) bool {
		switch key {
		case "name":
			sku.Name = self.text()
		case "skuId":
			sku.SkuId = self.text()
		case "description":
			sku.Description = self.text()
		case "serviceRegions":
			self.list(func() {
				sku.ServiceRegions = append(sku.ServiceRegions, self.text())
			})
		case "category":
			self.object(func(name string) bool {
				switch name {
				case "resourceFamily":
					sku.ResourceFamily = self.text()
				case "resourceGroup":
					sku.ResourceGroup = self.text()
				case "usageType":
					sku.UsageType = self.text()
				default:
					return false
				}
				return true
			})
		case "pricingInfo":
			self.list(func() {
				price := self.version()
				if n := len(sku.PricingInfo); n > 0 && !sku.PricingInfo[n-1].EffectiveTime.Before(price.EffectiveTime) {
					self.fail()
				}
				sku.PricingInfo = append(sku.PricingInfo, price)
			})
		default:
			return false
		}
		return true
	})
	parts := strings.SplitN(sku.Name, "/", 4)
	if len(parts) != 4 || parts[0] != "services" || parts[1] == "" || parts[2] != "skus" ||
		parts[3] != sku.SkuId || sku.SkuId == "" || strings.Contains(sku.SkuId, "/") || len(sku.PricingInfo) == 0 {
		self.fail()
	}
	return sku
}

// Read each published version without inferring which one a caller should apply.
func (self *cloudGcpPricePage) version() CloudGcpPriceVersion {
	var price CloudGcpPriceVersion
	self.object(func(key string) bool {
		switch key {
		case "effectiveTime":
			at, err := time.Parse(time.RFC3339Nano, self.text())
			if err != nil {
				self.fail()
			}
			price.EffectiveTime = at
		case "currencyConversionRate":
			price.CurrencyConversionRate = self.number()
		case "pricingExpression":
			self.object(func(field string) bool {
				switch field {
				case "usageUnit":
					price.UsageUnit = self.text()
				case "baseUnit":
					price.BaseUnit = self.text()
				case "displayQuantity":
					price.DisplayQuantity = self.number()
				case "baseUnitConversionFactor":
					price.BaseUnitConversionFactor = self.number()
				case "tieredRates":
					var previous float64
					self.list(func() {
						tier := self.tier()
						// Compare the wire's double thresholds only. Keep the original
						// decimal spelling and never convert the price pair to a float.
						start, err := tier.StartUsageAmount.Float64()
						if err != nil || start < 0 || len(price.TieredRates) > 0 &&
							(start <= previous || tier.CurrencyCode != price.TieredRates[0].CurrencyCode) {
							self.fail()
						}
						previous = start
						price.TieredRates = append(price.TieredRates, tier)
					})
				default:
					return false
				}
				return true
			})
		case "aggregationInfo":
			self.object(func(field string) bool {
				switch field {
				case "aggregationLevel":
					price.AggregationLevel = self.text()
				case "aggregationInterval":
					price.AggregationInterval = self.text()
				case "aggregationCount":
					price.AggregationCount = self.integer()
				default:
					return false
				}
				return true
			})
		default:
			return false
		}
		return true
	})
	if price.EffectiveTime.IsZero() || price.UsageUnit == "" || len(price.TieredRates) == 0 {
		self.fail()
	}
	return price
}

// Protobuf omits zero scalars. Money units are quoted int64, nanos are signed integers.
func (self *cloudGcpPricePage) tier() CloudGcpPriceTier {
	tier := CloudGcpPriceTier{StartUsageAmount: "0"}
	self.object(func(key string) bool {
		switch key {
		case "startUsageAmount":
			tier.StartUsageAmount = self.number()
		case "unitPrice":
			self.object(func(field string) bool {
				switch field {
				case "currencyCode":
					tier.CurrencyCode = self.text()
				case "units":
					units, err := strconv.ParseInt(self.text(), 10, 64)
					if err != nil {
						self.fail()
					}
					tier.Units = units
				case "nanos":
					tier.Nanos = self.integer()
				default:
					// A misspelled money field must never become a zero amount.
					self.fail()
				}
				return true
			})
		default:
			// The threshold can also default to zero, so reject unknown tier keys.
			self.fail()
		}
		return true
	})
	if len(tier.CurrencyCode) != 3 || tier.Nanos <= -1e9 || tier.Nanos >= 1e9 ||
		tier.Units > 0 && tier.Nanos < 0 || tier.Units < 0 && tier.Nanos > 0 {
		self.fail()
	}
	for _, letter := range tier.CurrencyCode {
		if letter < 'A' || 'Z' < letter {
			self.fail()
		}
	}
	return tier
}

// Reads Compute Engine's catalog in USD page by page, each page's body streamed through ReadCloudGcpPricePage and each
// SKU visited, following nextPageToken for at most ListPageMaxCount pages. A token that repeats is refused, so a page
// never loops back. token is the setup's or the kept credential's: the catalog is public to any of Google's tokens.
func (self *cloudGcpApi) readCatalog(ctx context.Context, token []byte, visit func(CloudGcpPriceSku) error) error {
	base, err := self.settings.endpoint(CloudGcpServiceCloudBilling)
	if err != nil {
		return err
	}
	if self.settings.PriceServiceId == "" || strings.ContainsAny(self.settings.PriceServiceId, "/?#") {
		return fmt.Errorf("%w: no catalog service", errCloudGcpSettings)
	}
	page := func(pageToken string) (string, error) {
		query := url.Values{}
		query.Set("currencyCode", "USD")
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		}
		requestCtx, end := self.requestContext(ctx)
		defer end()
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet,
			base+"/v1/services/"+url.PathEscape(self.settings.PriceServiceId)+"/skus?"+query.Encode(), nil)
		if err != nil {
			return "", fmt.Errorf("%w: the catalog url does not read", errCloudGcpSettings)
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", connectUserAgent())
		if token != nil {
			request.Header.Set("Authorization", "Bearer "+string(token))
		}
		response, err := self.client.Do(request)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", fmt.Errorf("%w: the catalog request did not complete", errCloudGcpUnavailable)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			data, _ := io.ReadAll(io.LimitReader(response.Body, self.settings.ResponseMaxByteCount))
			defer clear(data)
			return "", cloudGcpRefusal(response.StatusCode, data)
		}
		return ReadCloudGcpPricePage(response.Body, self.settings.Price, visit)
	}
	seen := map[string]bool{}
	pageToken := ""
	for range self.settings.ListPageMaxCount {
		next, err := page(pageToken)
		if err != nil {
			return err
		}
		if next == "" {
			return nil
		}
		if seen[next] {
			return fmt.Errorf("%w: a catalog page token repeated", errCloudGcpResponse)
		}
		seen[next] = true
		pageToken = next
	}
	return fmt.Errorf("%w: past %d catalog pages", errCloudGcpResponse, self.settings.ListPageMaxCount)
}
