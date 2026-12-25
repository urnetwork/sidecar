//go:build !ios_extension && !sidecar_http && !js

// What each provider key was used for (DESIGN-THIRD-PASS §56.6): this calendar month (UTC) and all time, by model, in
// tokens and about how many dollars. It is read from the person's own record, by the rules a plan's use is read by
// (plan_usage.go). It is never in the compute balance's spend, never on a statement and never sent to URnetwork.
//
// The dollars are what each call was settled at, so a call that ended without the provider's counts is in them at the
// most it could cost, and is counted apart as not reported. A model with no price costs nothing here: its key's view
// says that the price is unknown.
//
// Functions here are safe for concurrent use; a value is not.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The person's record can't be read now, which is not the same as no use.
var ErrProviderKeyUsageUnavailable = errors.New("what your provider keys were used for can't be read now")

// Calls of one key and model in one span. Input already includes cache reads and writes, and output the thinking.
type ProviderKeyUsageCount struct {
	Calls        uint64 `json:"calls"`
	InputTokens  uint64 `json:"input_tokens"`
	OutputTokens uint64 `json:"output_tokens"`
	// About what they cost, to the millionth of a dollar for each call, rounded up.
	CostNanoUsd uint64 `json:"cost_nano_usd"`
	// Those of Calls whose answer ended with no counts.
	NotReported uint64 `json:"not_reported"`
}

// One key's use of one model, by the model's name here.
type ProviderKeyUsage struct {
	Slug    string                `json:"slug"`
	Model   string                `json:"model"`
	Month   ProviderKeyUsageCount `json:"month"`
	AllTime ProviderKeyUsageCount `json:"all_time"`
}

// What the keys were used for, with the month's name as 2026-12.
type ProviderKeyUsages struct {
	Month string              `json:"month"`
	Rows  []*ProviderKeyUsage `json:"rows"`
}

// Counts saturate as the record's usage counters do.
func (self *ProviderKeyUsageCount) add(call *protocol.ModelCallBody) {
	self.Calls = recordCostAdd(self.Calls, 1)
	self.InputTokens = recordCostAdd(self.InputTokens, call.GetInputTokens())
	self.OutputTokens = recordCostAdd(self.OutputTokens, call.GetOutputTokens())
	cost := uint64(math.MaxUint64)
	if micro := call.GetReportedMicroUsd(); micro <= math.MaxUint64/1000 {
		cost = 1000 * micro
	}
	self.CostNanoUsd = recordCostAdd(self.CostNanoUsd, cost)
	if call.GetInputTokens() == 0 && call.GetOutputTokens() == 0 {
		self.NotReported = recordCostAdd(self.NotReported, 1)
	}
}

// One key and one name of its models.
type providerKeyUsageKey struct {
	slug  string
	model string
}

// The rows of one read.
type providerKeyUsageRows struct {
	vault Id
	month string
	// the month's first instant and the read's own time, in Unix milliseconds
	firstMs int64
	lastMs  int64
	rows    map[providerKeyUsageKey]*ProviderKeyUsage
}

// Starts the rows of a vault's current month.
func newProviderKeyUsageRows(vault Id, now time.Time) *providerKeyUsageRows {
	month, _ := providerKeyMonth(now)
	first := time.Date(now.UTC().Year(), now.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	return &providerKeyUsageRows{vault: vault, month: month, firstMs: first.UnixMilli(), lastMs: now.UnixMilli(), rows: map[providerKeyUsageKey]*ProviderKeyUsage{}}
}

// Adds a key's call to its key and model.
func (self *providerKeyUsageRows) take(row *recordInlineRow) {
	body, atMs := personalModelCall(row, self.vault, RecordModelCallRouteKey, self.lastMs)
	if body == nil {
		return
	}
	key := providerKeyUsageKey{slug: body.GetProvider(), model: body.GetModel()}
	usage := self.rows[key]
	if usage == nil {
		usage = &ProviderKeyUsage{Slug: key.slug, Model: key.model}
		self.rows[key] = usage
	}
	usage.AllTime.add(body)
	if self.firstMs <= atMs {
		usage.Month.add(body)
	}
}

// By key, then the dearest of all time, then the name.
func (self *providerKeyUsageRows) list() *ProviderKeyUsages {
	usages := &ProviderKeyUsages{Month: self.month, Rows: []*ProviderKeyUsage{}}
	for _, row := range self.rows {
		usages.Rows = append(usages.Rows, row)
	}
	slices.SortFunc(usages.Rows, func(a *ProviderKeyUsage, b *ProviderKeyUsage) int {
		return cmp.Or(cmp.Compare(a.Slug, b.Slug), cmp.Compare(b.AllTime.CostNanoUsd, a.AllTime.CostNanoUsd), cmp.Compare(a.Model, b.Model))
	})
	return usages
}

// What the person's keys were used for, a removed key's calls with them, since they are still in the record.
func (self *Sidecar) ProviderKeyUsage(ctx context.Context) (*ProviderKeyUsages, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	rows := (*providerKeyUsageRows)(nil)
	read := self.readPersonalModelCalls(ctx, identity.SidecarId, func(vault Id) func(row *recordInlineRow) {
		rows = newProviderKeyUsageRows(vault, clockOrReal(self.clock).Now())
		return rows.take
	})
	if !read {
		return nil, ErrProviderKeyUsageUnavailable
	}
	return rows.list(), nil
}
