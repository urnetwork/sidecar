// Each TEE seller's monthly bill as an operator files it (DESIGN-COMPUTE.md §50.11, D-CACHE-25): what URnetwork's
// account at the seller shows for a closed month, copied into one file of the environment's config, so the cached-price
// check has a bill to read where the seller gives none by an API. It holds counts and amounts of URnetwork's own
// account, never a key, a network or a request.
//
//	providers:
//	  chutes:
//	    "2026-12":
//	      - {model: zai-org/GLM-5.2-TEE, cached_tokens: 4000000, cached_usd: "0.125"}
//
//	model          the seller's own id, the catalog's provider_model_id; several lines of one model are summed
//	cached_tokens  the cached input tokens the line bills
//	cached_usd     what it bills them, in dollars before the network's markup, at most nine places
//	[]             a month that billed no cached token
//
// The file is read anew at each check, so a bill filed late is read at the next hourly run. A seller with no section is
// one whose bills nobody files: its models keep the cached prices its catalog lists, and nothing is said of it. A
// section without the month is a bill still to be filed, reported at each run until it is. A file that does not read
// whole gives no seller's bill, since what is wrong with it may be in any of them.

package computeservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar/model"
)

// The file's name in config/<env>/.
const ComputeSellerBillFileName = "compute_seller_bills.yml"

// A month's key in the file, as time.Parse reads it. An identifier.
const computeSellerBillMonth = "2006-01"

// A file of sellers' bills that does not read whole, or lacks a month it should have.
var ErrComputeSellerBillFile = errors.New("compute seller bill file")

// The file's bounds. DefaultComputeSellerBillFileSettings is the only place a default is set.
type ComputeSellerBillFileSettings struct {
	// The largest file read: 1 MiB, some thousands of lines.
	MaxByteCount int
}

// The defaults.
func DefaultComputeSellerBillFileSettings() *ComputeSellerBillFileSettings {
	return &ComputeSellerBillFileSettings{MaxByteCount: 1024 * 1024}
}

// The file as written.
type computeSellerBillFile struct {
	Providers map[string]map[string][]*computeSellerBillFileLine `yaml:"providers"`
}

// One line as written. A member left out is nil, which refuses the line.
type computeSellerBillFileLine struct {
	Model        string  `yaml:"model"`
	CachedTokens *int64  `yaml:"cached_tokens"`
	CachedUsd    *string `yaml:"cached_usd"`
}

// Each seller's bills by the first instant of their UTC month, nil bytes an empty file. Refused whole: a file past the
// bound, an unknown member, a second document, a slug that is no inference seller, a key that is no month, and a line
// without all three members, with a count below zero or an amount that is no plain decimal of at most nine places.
func ParseComputeSellerBills(data []byte, settings *ComputeSellerBillFileSettings) (map[ComputeProviderId]map[time.Time][]*ComputeSellerBillLine, error) {
	if settings == nil {
		settings = DefaultComputeSellerBillFileSettings()
	}
	if settings.MaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: the file is past %d bytes", ErrComputeSellerBillFile, settings.MaxByteCount)
	}
	file := &computeSellerBillFile{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %v", ErrComputeSellerBillFile, err)
	}
	if err := decoder.Decode(&computeSellerBillFile{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the file holds a second document", ErrComputeSellerBillFile)
	}
	bills := map[ComputeProviderId]map[time.Time][]*ComputeSellerBillLine{}
	// in order, so a file refused for two reasons always names the same one
	for _, slug := range slices.Sorted(maps.Keys(file.Providers)) {
		provider := ComputeProviderId(slug)
		if kind, known := ComputeProviderKindOf(provider); !known || kind != ComputeProviderKindInference {
			return nil, fmt.Errorf("%w: %q is no inference seller this build knows", ErrComputeSellerBillFile, slug)
		}
		months := map[time.Time][]*ComputeSellerBillLine{}
		for _, key := range slices.Sorted(maps.Keys(file.Providers[slug])) {
			month, err := time.Parse(computeSellerBillMonth, key)
			if err != nil || month.Format(computeSellerBillMonth) != key {
				return nil, fmt.Errorf("%w: %s: %q is no month such as 2026-12", ErrComputeSellerBillFile, slug, key)
			}
			lines := []*ComputeSellerBillLine{}
			for index, written := range file.Providers[slug][key] {
				line, err := written.line()
				if err != nil {
					return nil, fmt.Errorf("%w: %s, %s, line %d: %w", ErrComputeSellerBillFile, slug, key, index+1, err)
				}
				lines = append(lines, line)
			}
			months[month] = lines
		}
		bills[provider] = months
	}
	return bills, nil
}

// The line's counts, its amount exact.
func (self *computeSellerBillFileLine) line() (*ComputeSellerBillLine, error) {
	if self == nil || strings.TrimSpace(self.Model) == "" || self.CachedTokens == nil || self.CachedUsd == nil {
		return nil, errors.New("a line needs model, cached_tokens and cached_usd")
	}
	if *self.CachedTokens < 0 {
		return nil, errors.New("cached_tokens is below zero")
	}
	amount, err := (&computeDirectDecimal{text: strings.TrimSpace(*self.CachedUsd)}).nanoUsd()
	if err != nil {
		return nil, errors.New("cached_usd is no plain decimal of at most nine places")
	}
	return &ComputeSellerBillLine{ModelId: strings.TrimSpace(self.Model), CachedTokens: *self.CachedTokens, CachedNanoUsd: amount}, nil
}

// Every inference seller's bill as read's file gives it, for ComputeCachedPriceCheckArgs.Bills. read answers the file as
// it is now, and ErrComputeSellerBillUnfiled where the deployment has none. nil settings take the defaults.
func ComputeSellerBillsFiled(read func(ctx context.Context) ([]byte, error), settings *ComputeSellerBillFileSettings) map[ComputeProviderId]ComputeSellerBill {
	bills := map[ComputeProviderId]ComputeSellerBill{}
	for _, provider := range ComputeProviderIds() {
		if kind, _ := ComputeProviderKindOf(provider); kind == ComputeProviderKindInference {
			bills[provider] = &computeSellerBillFiled{provider: provider, read: read, settings: settings}
		}
	}
	return bills
}

// One seller's bills in the file.
type computeSellerBillFiled struct {
	provider ComputeProviderId
	read     func(ctx context.Context) ([]byte, error)
	settings *ComputeSellerBillFileSettings
}

// See ComputeSellerBill.
func (self *computeSellerBillFiled) CachedBill(ctx context.Context, month time.Time) ([]*ComputeSellerBillLine, error) {
	data, err := self.read(ctx)
	if err != nil {
		return nil, err
	}
	bills, err := ParseComputeSellerBills(data, self.settings)
	if err != nil {
		return nil, err
	}
	months, filed := bills[self.provider]
	if !filed {
		return nil, ErrComputeSellerBillUnfiled
	}
	lines, filed := months[model.ComputeUtcMonth(month)]
	if !filed {
		return nil, fmt.Errorf("%w: %s's bill for %s is still to be filed", ErrComputeSellerBillFile, self.provider, month.UTC().Format(computeSellerBillMonth))
	}
	return lines, nil
}
