//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Synthetic Catalog v1 pages generated in memory. No response came from a provider.

package sidecar_test

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// A made-up sku with a history, usage tiers, regional availability and optional metadata.
const testCloudGcpPriceSku = ` {
	"name":"services/test-provider/skus/test-sku",
	"skuId":"test-sku",
	"description":"synthetic unit",
	"category":{"resourceFamily":"Compute","resourceGroup":"test-group","usageType":"OnDemand"},
	"serviceRegions":["test-east","test-west"],
	"pricingInfo":[
		{
			"effectiveTime":"2026-01-01T00:00:00Z",
			"pricingExpression":{"usageUnit":"h","tieredRates":[
				{"unitPrice":{"currencyCode":"USD"}}
			]}
		},
		{
			"effectiveTime":"2026-02-01T00:00:00.001Z",
			"currencyConversionRate":1.000,
			"pricingExpression":{
				"usageUnit":"h","displayQuantity":1000,"baseUnit":"s","baseUnitConversionFactor":3600,
				"tieredRates":[
					{"startUsageAmount":0,"unitPrice":{"currencyCode":"USD","units":"9007199254740993","nanos":999999999}},
					{"startUsageAmount":1.25e2,"unitPrice":{"currencyCode":"USD","units":"-1","nanos":-1}}
				]
			},
			"aggregationInfo":{"aggregationLevel":"PROJECT","aggregationInterval":"MONTHLY","aggregationCount":1}
		}
	],
	"extra":{"ignored":[1,{"text":"braces } and ]"}]}
}`

// Field order, short reads and escaped delimiters do not change the price components.
func TestCloudGcpPriceTimeline(t *testing.T) {
	second := strings.ReplaceAll(testCloudGcpPriceSku, "test-sku", "second")
	body := `{"nextPageToken":"test\/page+2=","skus":[` + testCloudGcpPriceSku + "," + second + "]}"
	var skus []sidecar.CloudGcpPriceSku
	token, err := sidecar.ReadCloudGcpPricePage(iotest.OneByteReader(strings.NewReader(body)), nil, func(sku sidecar.CloudGcpPriceSku) error {
		skus = append(skus, sku)
		return nil
	})
	if err != nil || token != "test/page+2=" || len(skus) != 2 || skus[1].SkuId != "second" {
		t.Fatalf("got token %q, %d rows, error %v", token, len(skus), err)
	}
	sku := skus[0]
	if sku.Name != "services/test-provider/skus/test-sku" || sku.SkuId != "test-sku" ||
		sku.Description != "synthetic unit" || sku.ResourceFamily != "Compute" || sku.ResourceGroup != "test-group" ||
		sku.UsageType != "OnDemand" || strings.Join(sku.ServiceRegions, ",") != "test-east,test-west" ||
		len(sku.PricingInfo) != 2 {
		t.Fatalf("resource changed: %+v", sku)
	}
	free := sidecar.CloudGcpPriceTier{CurrencyCode: "USD", StartUsageAmount: "0"}
	if rates := sku.PricingInfo[0].TieredRates; len(rates) != 1 || rates[0] != free {
		t.Fatalf("zero scalars did not survive omission: %+v", rates)
	}
	price := sku.PricingInfo[1]
	if price.EffectiveTime.Format(time.RFC3339Nano) != "2026-02-01T00:00:00.001Z" || price.CurrencyConversionRate != "1.000" ||
		price.UsageUnit != "h" || price.DisplayQuantity != "1000" || price.BaseUnit != "s" ||
		price.BaseUnitConversionFactor != "3600" || price.AggregationLevel != "PROJECT" ||
		price.AggregationInterval != "MONTHLY" || price.AggregationCount != 1 || len(price.TieredRates) != 2 {
		t.Fatalf("pricing expression changed: %+v", price)
	}
	first := sidecar.CloudGcpPriceTier{StartUsageAmount: "0", CurrencyCode: "USD", Units: 9007199254740993, Nanos: 999999999}
	last := sidecar.CloudGcpPriceTier{StartUsageAmount: "1.25e2", CurrencyCode: "USD", Units: -1, Nanos: -1}
	if price.TieredRates[0] != first || price.TieredRates[1] != last {
		t.Fatalf("tier order or precision changed: %+v", price.TieredRates)
	}
}

// The closing delimiter and clean end of input determine whether to release the next token.
func TestCloudGcpPricePageBoundary(t *testing.T) {
	for _, test := range []struct {
		body  string
		token string
	}{
		{body: `{"skus":[]}`},
		{body: `{"skus":[],"nextPageToken":""} `},
		{body: `{"skus":[],"nextPageToken":"test-next"}`, token: "test-next"},
	} {
		settings := sidecar.DefaultCloudGcpPriceSettings()
		settings.PageMaxByteCount = int64(len(test.body))
		token, err := sidecar.ReadCloudGcpPricePage(iotest.DataErrReader(strings.NewReader(test.body)), settings, func(sidecar.CloudGcpPriceSku) error {
			t.Fatal("empty page visited a sku")
			return nil
		})
		if err != nil || token != test.token {
			t.Errorf("exact fit %q gave token %q, error %v", test.body, token, err)
		}
	}
}

// No malformed price reaches the visitor, including a duplicate key with an escape.
func TestCloudGcpPriceRefusesInvalidRows(t *testing.T) {
	for _, change := range []struct {
		from string
		to   string
	}{
		{from: `"skuId":"test-sku"`, to: `"skuId":"wrong"`},
		{from: `"skuId":"test-sku"`, to: `"skuId":"test-sku","sk\u0075Id":"test-sku"`},
		{from: `"test-west"`, to: `null`},
		{from: `"pricingInfo"`, to: `"other"`},
		{from: `2026-02-01`, to: `2025-02-01`},
		{from: `2026-02-01`, to: `invalid`},
		{from: `"usageUnit":"h"`, to: `"usageUnit":""`},
		{from: `"tieredRates"`, to: `"missing"`},
		{from: `"currencyCode":"USD"`, to: `"currencyCode":"usd"`},
		{from: `1.25e2`, to: `"125"`},
		{from: `1.25e2`, to: `0`},
		{from: `1.25e2`, to: `-1`},
		{from: `1.25e2`, to: `1e9999`},
		{from: `"startUsageAmount":0`, to: `"StartUsageAmount":0`},
		{from: `"USD","units":"-1"`, to: `"EUR","units":"-1"`},
		{from: `"9007199254740993"`, to: `"9223372036854775808"`},
		{from: `"9007199254740993"`, to: `1`},
		{from: `"units"`, to: `"Units"`},
		{from: `"nanos":999999999`, to: `"nanos":1000000000`},
		{from: `"nanos":999999999`, to: `"nanos":-1`},
		{from: `"nanos":-1`, to: `"nanos":1`},
		{from: `"nanos":-1`, to: `"nanos":-1000000000`},
		{from: `"nanos":-1`, to: `"nanos":-1,"nanos":-1`},
	} {
		row := strings.Replace(testCloudGcpPriceSku, change.from, change.to, 1)
		if row == testCloudGcpPriceSku {
			t.Fatalf("missing fixture fragment %q", change.from)
		}
		body := `{"nextPageToken":"test","skus":[` + row + "]}"
		token, err := sidecar.ReadCloudGcpPricePage(strings.NewReader(body), nil, func(sidecar.CloudGcpPriceSku) error {
			t.Fatalf("visited invalid row for %q", change.to)
			return nil
		})
		if token != "" || err != sidecar.ErrCloudGcpPricePage {
			t.Errorf("change to %q gave token %q, error %v", change.to, token, err)
		}
	}
}

// A faulty reader must not spin in the decoder.
type testCloudGcpStalledReader struct {
	reads int
}

// Yield no progress once, then a diagnostic if read again.
func (self *testCloudGcpStalledReader) Read(p []byte) (int, error) {
	self.reads++
	if self.reads > 1 {
		return 0, errors.New("unexpected second read")
	}
	return 0, nil
}

// Invalid arguments and a stalled source are refused before a row can be observed.
func TestCloudGcpPriceReaderRefusals(t *testing.T) {
	visitor := func(sidecar.CloudGcpPriceSku) error {
		t.Fatal("unexpected row")
		return nil
	}
	source := &testCloudGcpStalledReader{}
	if _, err := sidecar.ReadCloudGcpPricePage(nil, nil, visitor); err != sidecar.ErrCloudGcpPricePage {
		t.Fatalf("nil input returned %v", err)
	}
	if _, err := sidecar.ReadCloudGcpPricePage(source, nil, nil); err != sidecar.ErrCloudGcpPricePage || source.reads != 0 {
		t.Fatalf("nil visitor returned %v after %d reads", err, source.reads)
	}
	if _, err := sidecar.ReadCloudGcpPricePage(source, nil, visitor); err != sidecar.ErrCloudGcpPricePage || source.reads != 1 {
		t.Fatalf("stalled reader returned %v after %d reads", err, source.reads)
	}
}

// Neither a partial page nor an untrusted reader diagnostic is a continuation.
func TestCloudGcpPriceRefusesIncompletePages(t *testing.T) {
	for _, body := range []string{
		"", "null", "[]", "{}", `{"skus":null}`, `{"skus":[null]}`, `{"skus":{} }`,
		`{"skus":[],"skus":[]}`, `{"skus":[],"nextPageToken":null}`,
		`{"nextPageToken":"test","skus":[],"nextPageToken":"other"}`,
		`{"skus":[]}{}`, `{"skus":[]}xyz`, `{"skus":[` + testCloudGcpPriceSku + ",]}",
		`{"nextPageToken":"test","skus":[` + testCloudGcpPriceSku + "]",
	} {
		token, err := sidecar.ReadCloudGcpPricePage(strings.NewReader(body), nil, func(sidecar.CloudGcpPriceSku) error {
			return nil
		})
		if token != "" || err != sidecar.ErrCloudGcpPricePage {
			t.Errorf("invalid page returned token %q, error %v", token, err)
		}
	}
	sourceErr := errors.New("synthetic reader details")
	for _, body := range []string{`{"skus":[`, `{"skus":[],"nextPageToken":"test"}`} {
		source := io.MultiReader(strings.NewReader(body), iotest.ErrReader(sourceErr))
		token, err := sidecar.ReadCloudGcpPricePage(iotest.DataErrReader(source), nil, func(sidecar.CloudGcpPriceSku) error {
			return nil
		})
		if err != sidecar.ErrCloudGcpPricePage || token != "" {
			t.Fatalf("reader failure returned token %q, error %v", token, err)
		}
	}
}

// The visitor runs before the next source read and can stop the stream without a second row.
func TestCloudGcpPriceVisitorStopsEarly(t *testing.T) {
	stop := errors.New("visitor stopped")
	second := strings.NewReader("," + testCloudGcpPriceSku + "]}")
	input := io.MultiReader(strings.NewReader(`{"skus":[`+testCloudGcpPriceSku), second)
	before := second.Len()
	visits := 0
	token, err := sidecar.ReadCloudGcpPricePage(input, nil, func(sidecar.CloudGcpPriceSku) error {
		visits++
		return stop
	})
	if err != stop || token != "" || visits != 1 || second.Len() != before {
		t.Fatalf("stop returned token %q, visits %d, unread %d of %d, error %v", token, visits, second.Len(), before, err)
	}
}

// A single unclosed value, an unknown nested field and a run of whitespace must each stop
// after one entry plus a lookahead byte, even when the page budget is much larger.
func TestCloudGcpPriceEntryLimits(t *testing.T) {
	settings := sidecar.DefaultCloudGcpPriceSettings()
	settings.EntryMaxByteCount = 128
	large := strings.Repeat("x", 32*1024)
	for _, start := range []string{`{"skus":[{"skuId":"`, `{"skus":[{"unknown":"`, `{"nextPageToken":"`, `"`} {
		input := strings.NewReader(start + large)
		token, err := sidecar.ReadCloudGcpPricePage(input, settings, func(sidecar.CloudGcpPriceSku) error {
			return nil
		})
		if err != sidecar.ErrCloudGcpPriceLimit || token != "" || int64(input.Len()) < int64(len(large))-settings.EntryMaxByteCount-1 {
			t.Errorf("unbounded read for %q, unread %d, token %q, error %v", start, input.Len(), token, err)
		}
	}
	reader := strings.NewReader(`{"skus":[` + strings.Repeat(" ", 32*1024))
	_, err := sidecar.ReadCloudGcpPricePage(reader, settings, func(sidecar.CloudGcpPriceSku) error {
		return nil
	})
	if err != sidecar.ErrCloudGcpPriceLimit || int64(reader.Len()) < 32*1024-settings.EntryMaxByteCount-1 {
		t.Fatalf("whitespace overrun, unread %d, error %v", reader.Len(), err)
	}
}

// Check the exact row and page limits, independent settings and invalid values.
func TestCloudGcpPriceByteLimits(t *testing.T) {
	body := `{"skus":[` + testCloudGcpPriceSku + "]}"
	settings := sidecar.DefaultCloudGcpPriceSettings()
	settings.EntryMaxByteCount = int64(len(testCloudGcpPriceSku))
	settings.PageMaxByteCount = int64(len(body))
	visit := func(sidecar.CloudGcpPriceSku) error { return nil }
	if _, err := sidecar.ReadCloudGcpPricePage(strings.NewReader(body), settings, visit); err != nil {
		t.Fatalf("exact fit was refused: %v", err)
	}
	defaults := sidecar.DefaultCloudGcpPriceSettings()
	for _, pair := range [][2]int64{
		{settings.PageMaxByteCount, settings.EntryMaxByteCount - 1},
		{settings.PageMaxByteCount - 1, settings.EntryMaxByteCount},
		{0, settings.EntryMaxByteCount}, {settings.PageMaxByteCount, -1},
		{defaults.PageMaxByteCount + 1, settings.EntryMaxByteCount},
		{settings.PageMaxByteCount, defaults.EntryMaxByteCount + 1},
	} {
		limits := &sidecar.CloudGcpPriceSettings{PageMaxByteCount: pair[0], EntryMaxByteCount: pair[1]}
		token, err := sidecar.ReadCloudGcpPricePage(strings.NewReader(body), limits, visit)
		if err != sidecar.ErrCloudGcpPriceLimit || token != "" {
			t.Errorf("bad budget %v returned token %q, error %v", pair, token, err)
		}
	}
	if _, err := sidecar.ReadCloudGcpPricePage(strings.NewReader(body+" "), settings, visit); err != sidecar.ErrCloudGcpPriceLimit {
		t.Fatalf("extra page byte was accepted: %v", err)
	}
}

// Produce repeated test rows without constructing the catalog.
type testCloudGcpPriceRows struct {
	row       string
	position  int
	remaining int
}

// Emit at most one row fragment per read.
func (self *testCloudGcpPriceRows) Read(p []byte) (int, error) {
	if self.remaining == 0 {
		return 0, io.EOF
	}
	n := copy(p, self.row[self.position:])
	self.position += n
	if self.position == len(self.row) {
		self.position = 0
		self.remaining--
	}
	return n, nil
}

// Stream exactly 64 MiB, checking the last distinct row and a trailing continuation.
// The child probe counts the source, visitor and decoder together.
func TestCloudGcpPriceWorkingSet(t *testing.T) {
	heapprobe.Run(t, "cloud catalog", func() {
		prefix := `{"skus":[`
		suffix := strings.ReplaceAll(testCloudGcpPriceSku, "test-sku", "test-final") + `],"nextPageToken":"test-next"}`
		row := strings.Replace(testCloudGcpPriceSku, `"ignored"`, `"padding":"`+strings.Repeat("x", 8*1024)+`","ignored"`, 1) + ","
		available := 64*1024*1024 - len(prefix) - len(suffix)
		count := available / len(row)
		rows := &testCloudGcpPriceRows{row: row, remaining: count}
		input := io.MultiReader(strings.NewReader(prefix), rows, strings.NewReader(strings.Repeat(" ", available%len(row))+suffix))
		visited := 0
		token, err := sidecar.ReadCloudGcpPricePage(input, nil, func(sku sidecar.CloudGcpPriceSku) error {
			visited++
			if visited%128 == 0 {
				heapprobe.Sample()
			}
			if visited <= count && sku.SkuId != "test-sku" || visited == count+1 && sku.SkuId != "test-final" {
				t.Fatalf("unexpected row %d", visited)
			}
			return nil
		})
		if err != nil || token != "test-next" || visited != count+1 || rows.remaining != 0 {
			t.Fatalf("visited %d of %d rows, token %q, error %v", visited, count+1, token, err)
		}
	}, 4*1024*1024)
}
