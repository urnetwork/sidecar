// The folder rules in the authorization log, with the settings that every device and api run (owner decision 1593): a
// RepoPrefixRules by somebody who administers the repo takes effect at its position, a stranger's doesn't, and whoever
// starts from what the log retains, or at a base whose tail holds the set, has it too.
//
// On every leg: nothing here reads evs.

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestConfigLogTakesRepoPrefixRules(t *testing.T) {
	settings := testConfigLogSettings()
	net := newTestConfigNet(t)
	stranger := net.admitMemberDevice("rules stranger")
	repoId := net.createGeneralRepo("rules repo")
	if verdict := net.post(stranger, bridge.SignedType_SIGNED_REPO_PREFIX_RULES, net.prefixRules(repoId)); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRefused) {
		t.Fatalf("a stranger's set: %v", verdict.Refusal)
	}
	at := net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_PREFIX_RULES, net.prefixRules(repoId)).Pin.GetVersion()
	holds := func(name string, log *ConfigLog) {
		t.Helper()
		if rows := aclTestPrefixRows(aclTestLogRows(t, log), repoId); len(rows) != 1 || rows[0].GetAt() != at {
			t.Errorf("%s holds %v, not the set at %d", name, rows, at)
		}
	}
	holds("the log", net.log)

	started := func(name string) {
		t.Helper()
		retained := net.log.Retained()
		device, err := RestoreConfigLog(settings, retained, net.source)
		if err != nil {
			t.Fatal(err)
		}
		holds("a device started "+name, device)
		gate, err := RestoreConfigLogRowsOnly(settings, retained, net.rowsOnlySource(), nil)
		if err != nil {
			t.Fatal(err)
		}
		holds("a gate started "+name, gate)
	}
	started("from the entries")
	beforeFold := at - 1
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("after the set"))
	net.fold(net.owner, beforeFold, net.log.State().Base().GetConfigVersion()+1)
	started("at a base whose tail has the set")
}
