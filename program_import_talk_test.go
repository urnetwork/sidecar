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
		func(a *HarnessManageAgent) { a.Id = NewId() }, func(a *HarnessManageAgent) { a.Run = NewId() }, func(a *HarnessManageAgent) { a.Name = "other" },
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
