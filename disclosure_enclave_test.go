//go:build !ios_extension && !sidecar_http && !js

// An agents' enclave's acknowledgments are its sponsor's (DESIGN-COMPUTE §2.8, §11.4; INTEGRATION TOOL-4).

package sidecar

import (
	"errors"
	"fmt"
	"path"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// On a real Sidecar admitted as an agents' incarnation, what the sponsor acknowledged covers the enclave, from their
// vault, and nothing else does: the network's own acknowledgment of the same id never stands for it. Until the sponsor
// acknowledges, the person attached to its run may be asked. The enclave acknowledges nothing itself, and one whose
// admission no longer stands is refused rather than judged by the network's. An ordinary sidecar of the network and its
// indexer enclave read no sponsor.
func TestAgentsEnclaveReadsItsSponsorsAcknowledgments(t *testing.T) {
	ctx := t.Context()
	world := newTestEnclaveSponsorWorld(t)
	net, core := world.net, world.core
	store, err := newComputeDisclosureStore(core)
	if err != nil {
		t.Fatal(err)
	}
	registry := newTestDisclosureRegistry(t, &testDisclosureSource{policy: testDisclosurePolicy(t)})
	acks, err := NewComputeDisclosureAcks(&ComputeDisclosureAcksArgs{Store: store, Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	const service, search = "connect:google", "search:parallel"
	disclosure, err := registry.Disclosure(service)
	if err != nil {
		t.Fatal(err)
	}
	version := disclosure.Version()
	check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
		Registry: registry, Acks: acks, Network: testDisclosureNetworkAcks{service: version, search: version}, Now: core.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	unacknowledged := func(when string, id string) {
		t.Helper()
		verdict, err := check.Check(ctx, id)
		if err != nil || verdict.Scope != ComputeDisclosureScopePerson || verdict.Covered || !verdict.Askable || verdict.Acknowledged != 0 {
			t.Errorf("%s: %s is %+v, %v", when, id, verdict, err)
		}
	}
	unacknowledged("before the sponsor kept a harness config", service)

	world.vault.push(
		&evsTestChange{path: path.Dir(MemberHarnessConfigPath), children: []string{path.Base(MemberHarnessConfigPath)}},
		&evsTestChange{path: MemberHarnessConfigPath, content: []byte(fmt.Sprintf(`{"version":1,"compute":{"disclosures":{"%s":%d}}}`, service, version))},
	)
	verdict, err := check.Check(ctx, service)
	if err != nil || verdict.Scope != ComputeDisclosureScopePerson || !verdict.Covered || verdict.InGrace || verdict.Acknowledged != version {
		t.Fatalf("what the sponsor acknowledged: %+v, %v", verdict, err)
	}
	if err := acks.Await(ctx, service, version); err != nil {
		t.Errorf("a call that waited for the sponsor's acknowledgment: %v", err)
	}
	unacknowledged("another id", search)

	commits := world.commitCount()
	if err := acks.Ack(ctx, testDisclosureConfirmed(search, version)); !errors.Is(err, ErrDisclosureAckRefused) || world.commitCount() != commits {
		t.Errorf("an acknowledgment made in the enclave: %v, with %d commits more", err, world.commitCount()-commits)
	}

	if !core.agentsEnclave() {
		t.Error("the incarnation is not read as an agents' enclave")
	}
	indexer := net.incarnation("disclosure indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, testConfigId("disclosure indexer enclave")))
	own := core.currentIdentity()
	for name, sidecarId := range map[string]Id{"the indexer enclave": indexer.sidecarId, "the sponsor's device": net.sponsorDevice.sidecarId} {
		func() {
			core.stateLock.Lock()
			defer core.stateLock.Unlock()
			core.identity = own.clone()
			core.identity.SidecarId = sidecarId
		}()
		if core.agentsEnclave() {
			t.Errorf("%s reads a sponsor's acknowledgments", name)
		}
	}
	func() {
		core.stateLock.Lock()
		defer core.stateLock.Unlock()
		core.identity = own
	}()

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: own.SidecarId.Bytes(), SuspendId: aclTestSuspendId("disclosure enclave suspension"),
	})
	if verdict, err := check.Check(ctx, service); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Errorf("a suspended incarnation: %+v, %v", verdict, err)
	}
}
