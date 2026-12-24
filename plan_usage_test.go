//go:build !ios_extension && !sidecar_http && !js

// Count only model-call receipts in the current person's authorized vault.
package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One synthetic signed-body projection, with cached input already included.
func testPlanUsageRow(t *testing.T, vault Id, at time.Time, plan, model string) *recordInlineRow {
	t.Helper()
	call := &protocol.ModelCallBody{Model: model, Provider: plan, Route: RecordModelCallRoutePlan, InputTokens: 10, OutputTokens: 4, CacheReadTokens: 7, CacheWriteTokens: 2, StartedMillis: at.UnixMilli(), Exit: "device"}
	data, err := proto.Marshal(call)
	if err != nil {
		t.Fatal(err)
	}
	return &recordInlineRow{header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindModelCall), LogId: vault.Bytes(), TimeMillis: at.UnixMilli()}}, state: RecordEntryLive, body: data}
}

// The window begins at midnight UTC, 29 days before today, whose part so far is in it.
func TestPlanUsageCountsCallsAndTokens(t *testing.T) {
	now := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	vault := NewId()
	rows := newPlanUsageRows(vault, now)
	start := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{start.Add(-time.Millisecond), start, now, now.Add(time.Millisecond)} {
		rows.take(testPlanUsageRow(t, vault, at, "grok", "grok-x"))
	}
	rows.take(testPlanUsageRow(t, vault, now, "chatgpt", "chatgpt-a"))
	rows.take(testPlanUsageRow(t, vault, now, "grok", "grok-y"))
	got := rows.list()
	if len(got) != 3 || got[0].Plan != "chatgpt" || got[1].Model != "grok-x" || got[1].AllTime != (PlanUsageCount{Calls: 3, Tokens: 42}) ||
		got[1].DayCount != 30 || got[1].Recent != (PlanUsageCount{Calls: 2, Tokens: 28}) || got[2].AllTime.Calls != 1 {
		t.Fatalf("rows %+v", got)
	}
}

// A subscription cannot be counted twice through the run's cost body or
// become a monetary line in the person's ordinary balance.
func TestPlanUsageNeverInTotals(t *testing.T) {
	view := (&ComputeLabeler{}).SpendView(&ComputeSpend{HeldNanoUsd: 99})
	view.Plans = []*PlanUsage{{Plan: "grok", Model: "grok-x", AllTime: PlanUsageCount{Calls: 2, Tokens: 50}}}
	raw, err := json.Marshal(view.Plans)
	if err != nil || strings.Contains(string(raw), "usd") || strings.Contains(string(raw), "amount") || len(view.Lines) != 0 || view.AllTotal.Count != 0 || view.AllTotal.AmountNanoUsd != 0 || view.HeldNanoUsd != 99 {
		t.Fatalf("wrong totals %+v, %s, %v", view, raw, err)
	}
	cost := &RecordRunCost{}
	cost.AddCall(&protocol.ModelCallBody{Provider: "grok", Model: "grok-x", Route: RecordModelCallRoutePlan, InputTokens: 100}, nil)
	if len(cost.Usage) != 0 {
		t.Fatal("plan reached the cost body")
	}
}

// A real member and vault, with revocable consent and a separate admin.
type testPlanUsageAuth struct {
	RecordAuthUnavailable
	member, device, vault Id
	consent               bool
}

// The member owns only the enrolled device.
func (self *testPlanUsageAuth) Member(device Id) (Id, bool) {
	return self.member, device == self.device
}

// A vault is resolvable only for this specific member.
func (self *testPlanUsageAuth) Vault(member Id) (Id, bool) { return self.vault, member == self.member }

// The reader can be an admin, which grants no personal plan rights.
func (self *testPlanUsageAuth) Reads(vault, device Id) bool { return true }

// The device can lose personal consent while retaining read rights.
func (self *testPlanUsageAuth) Consented(vault, device Id) bool {
	return vault == self.vault && device == self.device && self.consent
}

// A foreign copy, invalid or erased body and revoked device must all fail.
func TestPlanUsageOwnRecordOnly(t *testing.T) {
	auth := &testPlanUsageAuth{member: NewId(), device: NewId(), vault: NewId(), consent: true}
	vault, ok := planUsageVault(auth, auth.device)
	if !ok || vault != auth.vault {
		t.Fatal("owner refused")
	}
	if _, ok := planUsageVault(auth, NewId()); ok {
		t.Fatal("admin disclosed personal usage")
	}
	now := time.UnixMilli(1800000000000)
	rows := newPlanUsageRows(vault, now)
	rows.take(testPlanUsageRow(t, NewId(), now, "grok", "foreign"))
	wrong := testPlanUsageRow(t, vault, now, "grok", "erased")
	wrong.state = RecordEntryErased
	rows.take(wrong)
	wrong.state = RecordEntryLive
	wrong.invalid = true
	rows.take(wrong)
	if len(rows.list()) != 0 {
		t.Fatal("read another account or a removed body")
	}
	auth.consent = false
	if _, ok := planUsageVault(auth, auth.device); ok {
		t.Fatal("lost consent still read")
	}
}
