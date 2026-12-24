//go:build !ios_extension && !sidecar_http && !js

// What the keys were used for, from receipts as the record holds them (provider_key_usage.go; DESIGN-THIRD-PASS §56.6).

package sidecar

import (
	"math"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One key's receipt in vault.
func testProviderKeyUsageRow(t *testing.T, vault Id, at time.Time, model string, change func(call *protocol.ModelCallBody)) *recordInlineRow {
	t.Helper()
	call := &protocol.ModelCallBody{
		Model: model, Provider: "anthropickey", Route: RecordModelCallRouteKey, InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 900,
		StartedMillis: at.UnixMilli(), ReportedMicroUsd: 2500, Exit: "device",
	}
	if change != nil {
		change(call)
	}
	if err := recordModelCallValidate(call); err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(call)
	if err != nil {
		t.Fatal(err)
	}
	header := &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindModelCall), LogId: vault.Bytes(), TimeMillis: at.UnixMilli()}}
	return &recordInlineRow{header: header, state: RecordEntryLive, body: data}
}

// The month begins at midnight UTC on its first day, a call without counts is in the cost and counted apart, and no
// plan's, other person's or erased call is in it. Nor is a key's call in a plan's use.
func TestProviderKeyUsageByModel(t *testing.T) {
	vault := NewId()
	// 2026-12-23 04:00 in Tokyo, which is the 22nd in UTC
	now := time.Date(2026, 12, 23, 4, 0, 0, 0, time.FixedZone("ahead", 9*3600))
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rows, plans := newProviderKeyUsageRows(vault, now), newPlanUsageRows(vault, now)
	erased := testProviderKeyUsageRow(t, vault, now, "anthropickey-claude-erased", nil)
	erased.state = RecordEntryErased
	for _, row := range []*recordInlineRow{
		testProviderKeyUsageRow(t, vault, first.Add(-time.Millisecond), "anthropickey-claude-a", nil),
		testProviderKeyUsageRow(t, vault, first, "anthropickey-claude-a", nil),
		testProviderKeyUsageRow(t, vault, now, "anthropickey-claude-a", func(call *protocol.ModelCallBody) {
			call.InputTokens, call.OutputTokens, call.CacheReadTokens, call.ReportedMicroUsd = 0, 0, 0, 9000
		}),
		testProviderKeyUsageRow(t, vault, now.Add(time.Millisecond), "anthropickey-claude-a", nil),
		testProviderKeyUsageRow(t, vault, now, "workkey-one", func(call *protocol.ModelCallBody) { call.Provider, call.ReportedMicroUsd = "workkey", 0 }),
		testProviderKeyUsageRow(t, vault, now, "anthropickey-claude-dear", func(call *protocol.ModelCallBody) { call.ReportedMicroUsd = math.MaxUint64 }),
		testProviderKeyUsageRow(t, NewId(), now, "anthropickey-claude-foreign", nil),
		testPlanUsageRow(t, vault, now, "grok", "grok-x"),
		erased, nil,
	} {
		rows.take(row)
		plans.take(row)
	}
	usages := rows.list()
	if usages.Month != "2026-12" || len(usages.Rows) != 3 {
		t.Fatalf("%s: %d rows", usages.Month, len(usages.Rows))
	}
	dear, usual, work := usages.Rows[0], usages.Rows[1], usages.Rows[2]
	if dear.Model != "anthropickey-claude-dear" || dear.Month.CostNanoUsd != math.MaxUint64 {
		t.Errorf("the dearest: %+v", dear)
	}
	if usual.Month != (ProviderKeyUsageCount{Calls: 2, InputTokens: 1000, OutputTokens: 100, CostNanoUsd: 11_500_000, NotReported: 1}) ||
		usual.AllTime != (ProviderKeyUsageCount{Calls: 3, InputTokens: 2000, OutputTokens: 200, CostNanoUsd: 14_000_000, NotReported: 1}) {
		t.Errorf("a key's model: %+v", usual)
	}
	if work.Slug != "workkey" || work.Month != (ProviderKeyUsageCount{Calls: 1, InputTokens: 1000, OutputTokens: 100}) {
		t.Errorf("a model without a price: %+v", work)
	}
	if got := plans.list(); len(got) != 1 || got[0].Plan != "grok" {
		t.Errorf("a key's calls are in the plans' use: %+v", got)
	}
}
