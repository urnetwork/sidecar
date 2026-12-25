//go:build !js && !ios_extension && !sidecar_http

package sidecar

// Where a person's redaction list applies: their devices and their agents' enclave.

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where the person's list applies, by the verified state a real network's log folds to (DESIGN-COMPUTE §37.5's tagged
// row, §37.6's key row). On their own device they decide. On their agents' enclave the list follows them: a value only
// they named is kept from what is sealed, shown and shared there, and nobody decides there. An indexer's enclave holds
// no list.
func TestRedactionsApplyOnThePersonsDevicesAndTheirAgentsEnclave(t *testing.T) {
	net := newTestEnclaveNet(t)
	agents := net.incarnation("agents enclave that follows a list")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(agents, net.member, testConfigId("enclave that follows a list")))
	indexer := net.incarnation("indexer enclave without a list")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, testConfigId("indexer without a list")))
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	const value = "blue-harbor-4417"
	for name, want := range map[string]struct {
		device                     Id
		personal, applies, follows bool
	}{
		"the person's own device":          {device: net.sponsorDevice.sidecarId, personal: true, applies: true},
		"their agents' enclave":            {device: agents.sidecarId, applies: true, follows: true},
		"the enclave of the network's own": {device: indexer.sidecarId},
	} {
		func() {
			defer nameTestCase(t, name)()
			host, _, _ := testPinSession(t, Id{7})
			list, err := host.Redactions()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := list.Redact([]byte(value)); err != nil {
				t.Fatal(err)
			}
			host.identity = &SidecarIdentity{NetworkId: host.identity.NetworkId, SidecarId: want.device}
			host.configFollower.Store(&SidecarConfigFollower{sidecar: host, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client})
			applied := host.activeRedactions()
			if personal := host.RedactionsPersonal(); personal != want.personal || (applied == list) != want.applies {
				t.Fatalf("personal %v, the list applies %v", personal, applied != nil)
			}
			if want.applies && list.following.Load() != want.follows {
				t.Fatalf("the list follows: %v", list.following.Load())
			}
			spool, err := host.Spool()
			if err != nil {
				t.Fatal(err)
			}
			sealed, _ := spool.Redactor().Redact([]byte("take " + value))
			shared, err := host.ScanSharedWrite([]byte("take " + value))
			if err != nil {
				t.Fatal(err)
			}
			if masked := !strings.Contains(string(sealed), value); masked != want.applies || (len(shared) != 0) != want.applies {
				t.Errorf("a value only the person named: masked %v, refused in a shared write %v", masked, len(shared) != 0)
			}
			if _, err := host.RedactValue(t.Context(), []byte("another harbor")); (err == nil) != want.personal || err != nil && !errors.Is(err, ErrRedactionsTagged) {
				t.Errorf("a decision there: %v", err)
			}
			if _, _, err := host.programHistoryList(); (err == nil) != want.personal {
				t.Errorf("the list for editing a program from history: %v", err)
			}
		}()
	}
}
