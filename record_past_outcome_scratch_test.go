// SCRATCH, not for commit: how many entries of a vault a new device would mark "not checked" (the lead's condition 2),
// over a real config log: a laptop that stands, a phone that was replaced, the new phone, 20 agents that ended, and two
// paired devices.

package sidecar

import (
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestScratchHowManyEntriesANewDeviceMarks(t *testing.T) {
	net := newTestConfigNet(t)
	laptop, tagId, vaultId := net.owner, testConfigId("tag agents"), testConfigId("vault")
	net.withTagOwner(tagId, net.ownerMemberId)
	net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	oldPhone := net.device("old phone", net.ownerMemberId)
	net.admitDevice(laptop, oldPhone, 0)
	type entry struct {
		who            string
		writer, stream Id
		pin, position  uint64
	}
	entries := []entry{}
	write := func(who string, writer Id, stream Id, count int) {
		for range count {
			entries = append(entries, entry{who: who, writer: writer, stream: stream, pin: net.n, position: net.n})
		}
	}
	paired := []testConfigDevice{net.admitPaired("paired 1"), net.admitPaired("paired 2")}
	for i := range 20 {
		agent := net.device(fmt.Sprintf("agent %d", i), Id{})
		net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, i%2 == 0, net.timeMs+240*testConfigHourMs, 0))
		// what an agent deposits, a device ingests: here the laptop
		write("ended agents, taken in by the laptop", agent.sidecarId, laptop.sidecarId, 23)
		// what the old phone took in
		write("ended agents, taken in by the old phone", agent.sidecarId, oldPhone.sidecarId, 2)
		write("the laptop", laptop.sidecarId, laptop.sidecarId, 10)
		write("the old phone", oldPhone.sidecarId, oldPhone.sidecarId, 10)
		net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(agent, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	}
	for _, device := range paired {
		state := newConfigRecordAuth(net.log.State(), time.UnixMilli(net.timeMs))
		t.Logf("a paired device writes %v, deposits %v in the vault", state.Writes(vaultId, device.sidecarId), state.Deposits(vaultId, device.sidecarId))
	}
	newPhone := net.device("new phone", net.ownerMemberId)
	net.admitDevice(laptop, newPhone, 0)
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(oldPhone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	write("the new phone", newPhone.sidecarId, newPhone.sidecarId, 100)
	net.fold(laptop, net.n, 3)
	net.fold(laptop, net.n, 4)
	log, err := RestoreConfigLog(testConfigLogSettings(), net.log.Retained(), net.source)
	if err != nil {
		t.Fatal(err)
	}
	started := newConfigRecordAuth(log.State(), time.UnixMilli(net.timeMs)).(*configRecordAuth)
	kept, whos := 0, []string{}
	byRule := map[string]map[string]int{}
	total := map[string]int{}
	mark := func(rule string, who string, marked bool) {
		if byRule[rule] == nil {
			byRule[rule] = map[string]int{}
		}
		if marked {
			byRule[rule][who] += 1
			byRule[rule]["all"] += 1
		}
	}
	for _, entry := range entries {
		if total[entry.who] == 0 {
			whos = append(whos, entry.who)
		}
		total[entry.who] += 1
		if _, err := started.AtPosition(entry.pin); err == nil {
			kept += 1
			continue
		}
		writerNow := started.Writes(vaultId, entry.writer) || started.Deposits(vaultId, entry.writer)
		streamNow := started.Writes(vaultId, entry.stream)
		writerThen := started.vaultRightAt(vaultId, entry.writer, entry.position)
		streamThen := started.vaultRightAt(vaultId, entry.stream, entry.pin)
		if streamThen.writes != recordPastYes || writerThen.writes != recordPastYes && writerThen.deposits != recordPastYes {
			t.Errorf("%s: the rows say %+v of the writer and %+v of the stream's owner", entry.who, writerThen, streamThen)
		}
		mark("as accepted: the writer's right has ended", entry.who, !writerNow || !streamNow)
		mark("and a standing ingester's word counts", entry.who, !streamNow)
	}
	t.Logf("%d entries, %v; %d at a pin the new device still keeps", len(entries), total, kept)
	for rule, counts := range byRule {
		t.Logf("%s: %d of %d marked", rule, counts["all"], len(entries))
		for _, who := range whos {
			t.Logf("    %s: %d of %d", who, counts[who], total[who])
		}
	}
}
