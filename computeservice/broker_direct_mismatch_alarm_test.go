package computeservice

// The direct-call mismatch's alarm names no network (DESIGN-COMPUTE IC-13, §9.11; QD-1476): BAL's record keeps the
// network, the call and both models, where an operator's review finds them (bal-direct-mismatch-register registers
// it), and the broker's alarm, its log line, its counter and the request's service line name the provider and the
// rows alone, as SRCH's sanctions records page.

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestDirectMismatchAlarmNamesNoNetwork(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	world.publishModels(2)
	lied, liedAuthorized := world.admit(testComputeId("request-1"), `{"n":1}`, 2)
	receipt := world.adapter.issue(lied.GetBodySha256(), &ComputeUsage{ModelId: "glm-5.2-max", InputTokens: 1000, OutputTokens: 1000})
	world.settleAnswer(world.settle(testSettleRequestOf(lied, liedAuthorized, receipt)))

	// the record has the network, the call and both models
	world.ledger.stateLock.Lock()
	mismatches := slices.Clone(world.ledger.mismatches)
	world.ledger.stateLock.Unlock()
	if len(mismatches) != 1 {
		t.Fatalf("%d mismatches flagged", len(mismatches))
	}
	mismatch := mismatches[0]
	if mismatch.NetworkId != world.fixture.networkId || mismatch.OpKey == (sidecar.Id{}) || mismatch.CatalogId == "" || mismatch.ServedModelId != "glm-5.2-max" {
		t.Fatalf("the record %+v", mismatch)
	}

	// the alarm was raised, by its kind alone
	if count := world.fixture.metrics.Value("urnetwork_compute_alarms_total", "direct_mismatch"); count != 1 {
		t.Fatalf("the mismatch alarm counted %v", count)
	}
	alarmLines := []string{}
	for _, line := range strings.Split(world.logger.text(), "\n") {
		if strings.Contains(line, "served another model") {
			alarmLines = append(alarmLines, line)
		}
	}
	if len(alarmLines) != 1 {
		t.Fatalf("%d alarm lines: %q", len(alarmLines), world.logger.text())
	}

	// no form of the network's id, nor of its device's, in the alarm's line, any log line, any metric or any service line
	forms := func(id sidecar.Id) []string {
		return []string{id.String(), hex.EncodeToString(id[:]), sidecar.EvsKeyId(id)}
	}
	network := forms(world.fixture.networkId)
	device := append(forms(world.fixture.sidecarId), forms(world.fixture.clientId)...)
	for _, form := range append(network, device...) {
		if strings.Contains(alarmLines[0], form) {
			t.Errorf("the alarm's line names %s: %s", form, alarmLines[0])
		}
	}
	for _, form := range network {
		if strings.Contains(world.logger.text(), form) {
			t.Errorf("a log line names the network as %s", form)
		}
		for _, line := range world.fixture.metrics.Dump() {
			if strings.Contains(line, form) {
				t.Errorf("a metric names the network: %s", line)
			}
		}
	}
	for _, entry := range world.fixture.serviceLog.lines() {
		for _, rowId := range entry.RowIds {
			if rowId == world.fixture.networkId || rowId == world.fixture.sidecarId || rowId == world.fixture.clientId {
				t.Errorf("the %s line names the network or its device", entry.Route)
			}
		}
	}
}
