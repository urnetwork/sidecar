//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import "testing"

// A suffixed name is legitimate, but only for the signed installation,
// incarnation and sole current session on that measured writer.
func TestImportTalkUsesExactSession(t *testing.T) {
	b := programImportBinding{EnclaveId: NewId(), Incarnation: 4, AgentId: NewId()}
	observed := RemoteHarnessEnclave{Name: "sample-2", EnclaveId: b.EnclaveId, Incarnation: 4, SidecarId: NewId()}
	other := observed
	other.Name = "sample"
	other.EnclaveId = NewId()
	if _, err := importEnclaveTarget([]RemoteHarnessEnclave{other, observed}, b); err == nil {
		t.Fatal("accepted two enclaves sharing the writer")
	}
	other.SidecarId = NewId()
	row, err := importEnclaveTarget([]RemoteHarnessEnclave{other, observed}, b)
	if err != nil || row != observed {
		t.Fatal("wrong target", err)
	}
	for _, rows := range [][]RemoteHarnessEnclave{{other}, {observed, observed}, {{Name: observed.Name, EnclaveId: b.EnclaveId, Incarnation: 3, SidecarId: observed.SidecarId}}, {{Name: observed.Name, EnclaveId: b.EnclaveId, Incarnation: 4}}} {
		if _, err := importEnclaveTarget(rows, b); err == nil {
			t.Fatal("ambiguous, revoked or replaced target")
		}
	}
	proof := &programImportAttachment{binding: b, target: RemoteHarnessTarget{Name: "enclave:sample-2"}, request: ProgramImportTalk{Input: "sample"}, session: NewId(), model: "reviewed"}
	agent := HarnessManageAgent{Name: "sample", Id: b.AgentId, Run: proof.session, Model: "reviewed"}
	live := &RemoteHarnessListEntry{RemoteHarnessView: RemoteHarnessView{Id: proof.target.Name, State: "running", Kind: "enclave", Reach: "allowed"}, Agents: []HarnessManageAgent{agent}}
	list := &RemoteHarnessList{Harnesses: []*RemoteHarnessListEntry{live}}
	if !proof.observed(list) {
		t.Fatal("matching row refused")
	}
	for _, change := range []func(*HarnessManageAgent){
		func(a *HarnessManageAgent) { a.Id = Id{} }, func(a *HarnessManageAgent) { a.Run = NewId() }, func(a *HarnessManageAgent) { a.Name = "other" },
		func(a *HarnessManageAgent) { a.Parent = &a.Id }, func(a *HarnessManageAgent) { a.Model = "changed" },
	} {
		other := agent
		change(&other)
		live.Agents = []HarnessManageAgent{other}
		if proof.observed(list) {
			t.Fatal("accepted a changed binding")
		}
		live.Agents = []HarnessManageAgent{agent, other}
		if proof.observed(list) {
			t.Fatal("accepted a duplicate binding")
		}
	}
}

// The roster's row has the id of the agent's card, which is never the running agent's. The session it opens has the
// running agent's, and is held to it.
func TestImportTalkFindsTheAgentByItsCard(t *testing.T) {
	device, cardId, runId := NewId(), NewId(), NewId()
	proof := &programImportAttachment{binding: programImportBinding{EnclaveId: NewId(), Incarnation: 1, AgentId: NewId()},
		target: RemoteHarnessTarget{Name: "enclave:sample"}, request: ProgramImportTalk{Input: "sample"}, session: runId, model: "reviewed"}
	read := &AgentRead{
		Card: &AgentCardView{AgentCardRead: &AgentCardRead{Card: &AgentCard{Name: "sample", AgentId: cardId, SidecarId: device, Model: "reviewed"},
			WriterSidecarId: device}},
		Status: &AgentStatusRead{Status: &AgentStatus{State: AgentStateIdle, RunId: runId}, WriterSidecarId: device, State: AgentStateIdle},
	}
	rows := sshDeviceAgentRows([]*AgentRead{read}, device)
	if len(rows) != 1 || rows[0].Id != cardId || rows[0].Id == proof.binding.AgentId {
		t.Fatalf("the roster lists %+v", rows)
	}
	list := &RemoteHarnessList{Harnesses: []*RemoteHarnessListEntry{{
		RemoteHarnessView: RemoteHarnessView{Id: proof.target.Name, State: "running", Kind: "enclave", Reach: "allowed"}, Agents: rows}}}
	if !proof.observed(list) {
		t.Fatal("the import's own agent is not found by its card")
	}
	opened := rows[0]
	if proof.matches(opened) {
		t.Fatal("an opened session of another agent than the import's is accepted")
	}
	opened.Id = proof.binding.AgentId
	if !proof.matches(opened) {
		t.Fatal("the import's own session is refused")
	}
}

// A second row without agent metadata is still an ambiguous host match.
func TestImportTalkRepeatedHost(t *testing.T) {
	b := programImportBinding{MemberId: NewId(), EnclaveId: NewId(), Incarnation: 8, AgentId: NewId()}
	row := RemoteHarnessEnclave{Name: "picked-3", EnclaveId: b.EnclaveId, Incarnation: 8, SidecarId: NewId()}
	different := row
	different.EnclaveId = NewId()
	for _, second := range []RemoteHarnessEnclave{
		{Name: row.Name, EnclaveId: different.EnclaveId, SidecarId: NewId(), Incarnation: 8},
		{Name: "renamed", EnclaveId: different.EnclaveId, SidecarId: row.SidecarId, Incarnation: 8},
	} {
		if _, err := importEnclaveTarget([]RemoteHarnessEnclave{row, second}, b); err == nil {
			t.Fatal("accepted duplicate name or writer")
		}
	}
	target := RemoteHarnessTarget{Name: "enclave:" + row.Name, MemberId: b.MemberId, EnclaveId: b.EnclaveId, writer: row.SidecarId, Incarnation: 8, NetworkId: NewId(), CallerId: NewId()}
	if !importTalkWriter(target, b, row) {
		t.Fatal("matching target refused")
	}
	for _, change := range []func(*RemoteHarnessTarget){
		func(t *RemoteHarnessTarget) { t.Name = "enclave:picked" },
		func(t *RemoteHarnessTarget) { t.writer = NewId() },
		func(t *RemoteHarnessTarget) { t.MemberId = NewId() },
		func(t *RemoteHarnessTarget) { t.EnclaveId = NewId() },
		func(t *RemoteHarnessTarget) { t.Incarnation++ },
		func(t *RemoteHarnessTarget) { t.DeviceId = NewId() },
	} {
		other := target
		change(&other)
		if importTalkWriter(other, b, row) {
			t.Fatal("changed target accepted")
		}
	}
	a := &programImportAttachment{binding: b, target: target, request: ProgramImportTalk{Input: "picked"}, session: NewId(), model: "personal"}
	view := RemoteHarnessView{Id: target.Name, Kind: "enclave", State: "running", Reach: "allowed"}
	agent := HarnessManageAgent{Name: a.request.Input, Id: b.AgentId, Run: a.session, Model: a.model}
	list := &RemoteHarnessList{Harnesses: []*RemoteHarnessListEntry{{RemoteHarnessView: view}, {RemoteHarnessView: view, Agents: []HarnessManageAgent{agent}}}}
	if a.observed(list) {
		t.Fatal("matched the second of two identical hosts")
	}
}

// Only a reviewed increase can name an amount. The target is never a
// caller-provided billing agent, even on a daemon control connection.
func TestImportActionFields(t *testing.T) {
	const base = `{"input":"sample","review":"current",`
	for _, suffix := range []string{
		`"action":"raise","amount_nano_usd":19}`,
		`"action":"stop","network":"paired"}`,
		`"action":"wake"}`,
		`"action":"retry"}`,
		`"action":"setup"}`,
	} {
		if !importRequestFields([]byte(base+suffix), true) {
			t.Fatal("valid fields refused", suffix)
		}
	}
	for _, suffix := range []string{
		`"action":"raise"}`,
		`"action":"raise","amount_nano_usd":0}`,
		`"action":"raise","amount_nano_usd":9223372036854775808}`,
		`"action":"raise","amount_nano_usd":19,"agent_id":"other"}`,
		`"action":"stop","amount_nano_usd":0}`,
		`"action":"setup","amount_nano_usd":19}`,
		`"action":"start"}`,
		`"action":"retry","action":"stop"}`,
		`"session":"one","session":"two"}`,
		`"session":"one","view":"previous"}`,
	} {
		if importRequestFields([]byte(base+suffix), true) || importRequestFields([]byte(base+suffix), false) {
			t.Fatal("ambiguous or expanded authority", suffix)
		}
	}
}
