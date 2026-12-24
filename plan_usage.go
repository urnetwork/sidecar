//go:build !ios_extension && !sidecar_http && !js

// Personal subscription usage (§30.7, §9.13). Read the signed model calls
// in the viewer's own vault only after the app's spend scope is authorized.
// The API, the program budget reader and tools never receive these rows.
package sidecar

import (
	"cmp"
	"context"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A count has no currency or charge. Input already includes cache reads and
// writes. Output already includes the provider's reasoning tokens.
type PlanUsageCount struct {
	Calls  uint64 `json:"calls"`
	Tokens uint64 `json:"tokens"`
}

// The spend view's window, the last DayCount UTC days through now, and all retained calls.
type PlanUsage struct {
	Plan     string         `json:"plan"`
	Model    string         `json:"model"`
	DayCount int            `json:"day_count"`
	Recent   PlanUsageCount `json:"recent"`
	AllTime  PlanUsageCount `json:"all_time"`
}

// Counts saturate as the record's usage counters do.
func (self *PlanUsageCount) add(call *protocol.ModelCallBody) {
	self.Calls = recordCostAdd(self.Calls, 1)
	self.Tokens = recordCostAdd(self.Tokens, recordCostAdd(call.GetInputTokens(), call.GetOutputTokens()))
}

// The same name at two companies represents two independent subscriptions.
type planUsageKey struct{ plan, model string }

// An ephemeral reduction. It keeps no account, request or credential.
type planUsageRows struct {
	vault       Id
	dayCount    int
	first, last int64
	rows        map[planUsageKey]*PlanUsage
}

// Today's UTC date and the dates before it form the window the credits' spend has (§30.7, Q-UI-13).
func newPlanUsageRows(vault Id, now time.Time) *planUsageRows {
	today := now.UTC()
	dayCount := protocol.DefaultComputeSpendSettings().DayCount
	first := time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1-dayCount)
	return &planUsageRows{vault: vault, dayCount: dayCount, first: first.UnixMilli(), last: now.UnixMilli(), rows: map[planUsageKey]*PlanUsage{}}
}

// The person's own call of route in row, a plan's or a provider key's, and when it began in Unix milliseconds; nil for
// any other row. Merge copies, erased and invalid bodies, forked branches and foreign vaults contribute nothing, nor
// does a call after last. The header time covers a call with no start.
func personalModelCall(row *recordInlineRow, vault Id, route string, last int64) (*protocol.ModelCallBody, int64) {
	if row == nil || row.invalid || row.header == nil || row.header.Header == nil || row.header.Kind() != RecordKindModelCall ||
		row.state != RecordEntryLive && row.state != RecordEntryArchived || recordIdOf(row.header.Header.GetLogId()) != vault {
		return nil, 0
	}
	body := &protocol.ModelCallBody{}
	if proto.Unmarshal(row.body, body) != nil || body.Route != route || body.Model == "" || recordModelCallValidate(body) != nil {
		return nil, 0
	}
	at := body.StartedMillis
	if at == 0 {
		at = row.header.Header.GetTimeMillis()
	}
	if at <= 0 || at > last {
		return nil, 0
	}
	return body, at
}

// Adds a plan's call to its plan and model.
func (self *planUsageRows) take(row *recordInlineRow) {
	body, at := personalModelCall(row, self.vault, RecordModelCallRoutePlan, self.last)
	if body == nil {
		return
	}
	key := planUsageKey{plan: body.Provider, model: body.Model}
	usage := self.rows[key]
	if usage == nil {
		usage = &PlanUsage{Plan: key.plan, Model: key.model, DayCount: self.dayCount}
		self.rows[key] = usage
	}
	usage.AllTime.add(body)
	if at >= self.first {
		usage.Recent.add(body)
	}
}

// Sort by service, then canonical model name.
func (self *planUsageRows) list() []*PlanUsage {
	rows := make([]*PlanUsage, 0, len(self.rows))
	for _, row := range self.rows {
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b *PlanUsage) int { return cmp.Or(cmp.Compare(a.Plan, b.Plan), cmp.Compare(a.Model, b.Model)) })
	return rows
}

// A device must be a consented device of this member. No sponsorship,
// admin rights or access to a team ledger substitutes for this check.
func planUsageVault(auth RecordAuthView, device Id) (Id, bool) {
	if auth == nil || device == (Id{}) {
		return Id{}, false
	}
	member, ok := auth.Member(device)
	if !ok {
		return Id{}, false
	}
	vault, ok := auth.Vault(member)
	if !ok || vault == (Id{}) || !auth.Consented(vault, device) || !auth.Reads(vault, device) {
		return Id{}, false
	}
	return vault, true
}

// A missing or no longer consented record adds no personal rows. Keep
// the ordinary charge view usable independently of a local record outage.
func (self *Sidecar) personalPlanUsage(ctx context.Context, device Id, now time.Time) []*PlanUsage {
	rows := (*planUsageRows)(nil)
	read := self.readPersonalModelCalls(ctx, device, func(vault Id) func(row *recordInlineRow) {
		rows = newPlanUsageRows(vault, now)
		return rows.take
	})
	if !read {
		return nil
	}
	return rows.list()
}

// Gives each model call in the vault of device's member to what start answers for that vault, false where the vault
// can't be read whole, or stopped being theirs while it was read. What was given then says nothing.
func (self *Sidecar) readPersonalModelCalls(ctx context.Context, device Id, start func(vault Id) func(row *recordInlineRow)) bool {
	record, err := self.Record()
	if err != nil || record == nil || record.writer == nil || record.writer.sidecarId != device {
		return false
	}
	vault, ok := planUsageVault(record.writer.auth(), device)
	if !ok {
		return false
	}
	reader := record.Reader()
	if reader == nil || reader.Sync(ctx, vault) != nil {
		return false
	}
	if err := reader.readModelCalls(ctx, vault, start(vault)); err != nil {
		return false
	}
	current, ok := planUsageVault(record.writer.auth(), device)
	return ok && current == vault
}

// Borrow each inline body while the reader holds its ordered snapshot.
// No body or header is retained past this lock.
func (self *RecordReader) readModelCalls(ctx context.Context, vault Id, take func(row *recordInlineRow)) error {
	done := ctx.Done()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	cursor := self.inlineBodiesWithLock(vault, done, RecordKindModelCall)
	for {
		row, err := cursor.next()
		if err != nil || row == nil {
			return err
		}
		take(row)
	}
}
