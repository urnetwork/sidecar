// compute_seller_bills.yml, the TEE sellers' monthly bills as this deployment's operator enters them (DESIGN-COMPUTE
// §50.11, D-CACHE-25): the deployment's ComputeSellerBill. No seller this build knows offers an account's bill to a
// program, so the cached tokens and their amount are copied from the invoice, or the account's usage export, into one
// file in config/<env>/, which compute_provider_prices reads again at every run that still waits for a month:
//
//	chutes:                             the seller's slug, one this build knows for inference
//	  2026-12:                          the UTC month
//	    - model: zai-org/GLM-5.2-TEE    the seller's own id for the model, the catalog's provider_model_id
//	      cached_tokens: 3000000        the cached input tokens the bill counts for it
//	      cached_usd: 0.375             what it bills for them, in dollars, at most nine places
//
// A bill may give a model several lines, which the check sums. A month that billed no cached token is entered as [].
// A file, seller or month that is not there is a bill still to be entered (ErrComputeSellerBillAwaited): the models keep
// their catalog's cached prices, and the next run looks again. The whole file is refused for one entry that does not
// hold, since a half-read bill would look like a count gap.
//
// It holds sums a model, no network's. A parsed file is read, never changed: safe for concurrent reads.

package computeservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// The file's name in config/<env>/.
const ComputeSellerBillFileName = "compute_seller_bills.yml"

// The form of its months.
const computeSellerBillMonthLayout = "2006-01"

// What a file that does not check refuses with.
var ErrComputeSellerBillFile = errors.New("compute_seller_bills.yml refused")

// The file's limits. DefaultComputeSellerBillFileSettings is the only place a default is set.
type ComputeSellerBillFileSettings struct {
	// The largest file read: 1 MiB, decades of months.
	MaxByteCount int
}

// The defaults.
func DefaultComputeSellerBillFileSettings() *ComputeSellerBillFileSettings {
	return &ComputeSellerBillFileSettings{MaxByteCount: 1024 * 1024}
}

// One line as the file writes it. Its pointers tell a field left out from a zero.
type computeSellerBillFileLine struct {
	Model        string  `yaml:"model"`
	CachedTokens *int64  `yaml:"cached_tokens"`
	CachedUsd    *string `yaml:"cached_usd"`
}

// The bills of a file, by seller and month.
type ComputeSellerBills struct {
	providerMonthLines map[ComputeProviderId]map[time.Time][]*ComputeSellerBillLine
}

// Parses and checks the file. Nothing, or no entry, is a file with no bill yet. nil settings take the defaults.
func ParseComputeSellerBills(data []byte, settings *ComputeSellerBillFileSettings) (*ComputeSellerBills, error) {
	if settings == nil {
		settings = DefaultComputeSellerBillFileSettings()
	}
	if settings.MaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: the file is past %d bytes", ErrComputeSellerBillFile, settings.MaxByteCount)
	}
	file := map[string]map[string][]*computeSellerBillFileLine{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %v", ErrComputeSellerBillFile, err)
	}
	if err := decoder.Decode(&map[string]any{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the file holds a second document", ErrComputeSellerBillFile)
	}
	bills := &ComputeSellerBills{providerMonthLines: map[ComputeProviderId]map[time.Time][]*ComputeSellerBillLine{}}
	for slug, months := range file {
		id := ComputeProviderId(slug)
		if kind, known := ComputeProviderKindOf(id); !known || kind != ComputeProviderKindInference {
			return nil, fmt.Errorf("%w: %q is no inference seller this build knows", ErrComputeSellerBillFile, slug)
		}
		monthLines := map[time.Time][]*ComputeSellerBillLine{}
		for text, entries := range months {
			month, err := time.Parse(computeSellerBillMonthLayout, text)
			if err != nil {
				return nil, fmt.Errorf("%w: %s's %q is no month, as 2026-12", ErrComputeSellerBillFile, slug, text)
			}
			if entries == nil {
				return nil, fmt.Errorf("%w: %s's %s lists nothing; a month that billed no cached token is []", ErrComputeSellerBillFile, slug, text)
			}
			lines := []*ComputeSellerBillLine{}
			for index, entry := range entries {
				line, err := entry.line()
				if err != nil {
					return nil, fmt.Errorf("%w: %s's %s, line %d: %w", ErrComputeSellerBillFile, slug, text, index+1, err)
				}
				lines = append(lines, line)
			}
			monthLines[month] = lines
		}
		bills.providerMonthLines[id] = monthLines
	}
	return bills, nil
}

// The line as the check reads it, or what it lacks.
func (self *computeSellerBillFileLine) line() (*ComputeSellerBillLine, error) {
	switch {
	case self == nil || strings.TrimSpace(self.Model) == "":
		return nil, errors.New("no model")
	case self.CachedTokens == nil || *self.CachedTokens < 0:
		return nil, errors.New("no count of cached_tokens")
	case self.CachedUsd == nil:
		return nil, errors.New("no cached_usd")
	}
	amount, err := (&computeDirectDecimal{text: *self.CachedUsd}).nanoUsd()
	if err != nil {
		return nil, fmt.Errorf("cached_usd %q is no plain amount in dollars of at most nine places", *self.CachedUsd)
	}
	return &ComputeSellerBillLine{ModelId: self.Model, CachedTokens: *self.CachedTokens, CachedNanoUsd: amount}, nil
}

// One seller's bills, as the file gives them at each read.
type computeSellerBillFile struct {
	provider ComputeProviderId
	read     func() ([]byte, error)
	settings *ComputeSellerBillFileSettings
}

var _ ComputeSellerBill = (*computeSellerBillFile)(nil)

// Every inference seller's bill in the file read answers, nil where the deployment has none. nil settings take the
// defaults.
func NewComputeSellerBillFile(read func() ([]byte, error), settings *ComputeSellerBillFileSettings) map[ComputeProviderId]ComputeSellerBill {
	bills := map[ComputeProviderId]ComputeSellerBill{}
	for _, id := range ComputeProviderIds() {
		if kind, known := ComputeProviderKindOf(id); known && kind == ComputeProviderKindInference {
			bills[id] = &computeSellerBillFile{provider: id, read: read, settings: settings}
		}
	}
	return bills
}

// See ComputeSellerBill.
func (self *computeSellerBillFile) CachedBill(ctx context.Context, month time.Time) ([]*ComputeSellerBillLine, error) {
	data, err := self.read()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrComputeSellerBillFile, err)
	}
	bills, err := ParseComputeSellerBills(data, self.settings)
	if err != nil {
		return nil, err
	}
	lines, entered := bills.providerMonthLines[self.provider][month.UTC()]
	if !entered {
		return nil, ErrComputeSellerBillAwaited
	}
	return lines, nil
}
