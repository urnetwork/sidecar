//go:build !ios_extension && !sidecar_http && !js

// Which device the product itself takes as an enclave's keeper, against a real signed network, and what its review says
// the enclave costs (§11.7).
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The keeper's settings over the evidence the product installs in its launch host. Only the ledger's and the broker's
// answers are the test's.
type testEnclaveKeeperHost struct {
	*testEnclaveKeeperChoice
	*EnclaveKeeperHost
	lefts   int
	leftErr error
	hour    uint64
}

// The broker's view of the running enclave, at the price it was started at.
func (self *testEnclaveKeeperHost) InspectEnclave(ctx context.Context, enclaveId Id, incarnation uint64) (*EnclaveInspection, error) {
	if self.hour == 0 {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return &EnclaveInspection{View: &protocol.EnclaveView{EnclaveId: enclaveId.Bytes(), Incarnation: incarnation, PricePerHour: self.hour}}, nil
}

// The product's evidence, not the choice fixture's.
func (self *testEnclaveKeeperHost) ObserveEnclaveKeeper(ctx context.Context, networkId Id, deviceId Id) (*EnclaveKeeperDevice, error) {
	return self.EnclaveKeeperHost.ObserveEnclaveKeeper(ctx, networkId, deviceId)
}

// See ObserveEnclaveKeeper.
func (self *testEnclaveKeeperHost) EnclaveCommitment(ctx context.Context, networkId Id, enclaveId Id) (int64, bool) {
	return self.EnclaveKeeperHost.EnclaveCommitment(ctx, networkId, enclaveId)
}

func newTestEnclaveKeeperHost(t *testing.T, owner bool, indexer bool) *testEnclaveKeeperHost {
	t.Helper()
	test := &testEnclaveKeeperHost{testEnclaveKeeperChoice: newTestEnclaveKeeperChoice(t, owner, indexer), hour: 6_000_000}
	test.EnclaveKeeperHost = &EnclaveKeeperHost{
		store: test.launch.store, state: test.launch.state,
		left: func(context.Context, Id) (int64, error) {
			test.lefts++
			return 3_600_000_000, test.leftErr
		},
	}
	test.launch.host = test
	return test
}

// The review of deviceId says want, empty for a device it takes, and only that device can be saved. A refusal reaches
// whoever confirms it all the same, and saves nothing.
func (self *testEnclaveKeeperHost) check(t *testing.T, name string, deviceId Id, want string) {
	t.Helper()
	review, err := self.settings.Plan(t.Context(), self.file.EnclaveId, deviceId.String())
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if review.Refusal != want || review.Eligible != (want == "") || !review.Matches(self.file.Name, self.file.EnclaveId, deviceId.String()) {
		t.Fatalf("%s: eligible %t, refused with %q, want %q", name, review.Eligible, review.Refusal, want)
	}
	if want == "" {
		return
	}
	for _, eligible := range []bool{false, true} {
		review.Eligible = eligible
		err := self.settings.Confirm(t.Context(), *review, SidecarActConfirmed)
		if !errors.Is(err, ErrEnclaveKeeperUnavailable) || !strings.HasSuffix(err.Error(), want) || len(self.vault.written) != 0 {
			t.Fatalf("%s: confirmed with %v, %d writes", name, err, len(self.vault.written))
		}
	}
}

// Whether a device of the member's own is taken: this one while its service manager keeps its daemon running, and any
// that stands as an indexer, for as long as it does.
func TestEnclaveKeeperHostTakesAlwaysOnDevices(t *testing.T) {
	test := newTestEnclaveKeeperHost(t, false, false)
	net, here := test.net, test.net.sponsorDevice
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	test.check(t, "this device, its daemon started by a command", here.sidecarId, enclaveKeeperHereNotOn)
	test.launch.store.settings.AlwaysOn = true
	test.check(t, "this device, its daemon run by its unit", here.sidecarId, "")

	// this device's unit says nothing of another device
	desktop := net.device("sponsor desktop", net.member)
	net.admitDevice(here, desktop, 0)
	test.check(t, "another device of the member", desktop.sidecarId, enclaveKeeperThereNotOn)
	net.mustPost(here, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(desktop, scope, false))
	test.check(t, "another device that is an indexer", desktop.sidecarId, "")
	net.mustPost(here, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(desktop, scope, true))
	test.check(t, "an indexer that was retired", desktop.sidecarId, enclaveKeeperThereNotOn)

	test.launch.store.settings.AlwaysOn = false
	net.mustPost(here, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(here, scope, false))
	test.check(t, "this device as an indexer", here.sidecarId, "")
	review, err := test.settings.Plan(t.Context(), test.file.EnclaveId, here.sidecarId.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); err != nil {
		t.Fatalf("save the indexer as the keeper: %v", err)
	}
	test.checkWrite(t, &here.sidecarId)
}

// Being always on makes no keeper of a device that may not admit the enclave for this member, and each is told apart.
func TestEnclaveKeeperHostRefusesDevicesWithoutAuthority(t *testing.T) {
	test := newTestEnclaveKeeperHost(t, false, false)
	net, here := test.net, test.net.sponsorDevice
	test.launch.store.settings.AlwaysOn = true
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER

	test.check(t, "an id the network has never seen", testConfigId("no such device"), enclaveKeeperUnknownDevice)
	page, _ := net.admitWorker(here, "sponsor page", net.member)
	test.check(t, "a read-only device", page.sidecarId, enclaveKeeperNoSigner)
	guest := net.incarnation("keeper guest")
	net.mustPost(here, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, testConfigId("another enclave")))
	test.check(t, "an enclave", guest.sidecarId, enclaveKeeperNoPerson)
	_, other := net.consentedMember("another")
	net.mustPost(other, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(other, scope, false))
	test.check(t, "another member's indexer", other.sidecarId, enclaveKeeperOtherMember)

	desktop := net.device("sponsor desktop", net.member)
	net.admitDevice(here, desktop, 0)
	net.mustPost(here, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(desktop, scope, false))
	test.check(t, "the member's indexer", desktop.sidecarId, "")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: desktop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("keeper desktop"),
	})
	test.check(t, "a suspended indexer", desktop.sidecarId, enclaveKeeperHeldDevice)
	spare := net.device("sponsor spare", net.member)
	net.admitDevice(here, spare, 0)
	net.mustPost(here, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(spare, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	test.check(t, "a removed device", spare.sidecarId, enclaveKeeperUnknownDevice)
}

// The network's indexer enclave is kept by an Owner's or an Admin's device, whichever of them asks.
func TestEnclaveKeeperHostOfTheNetworksIndexer(t *testing.T) {
	test := newTestEnclaveKeeperHost(t, true, true)
	net := test.net
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(net.sponsorDevice, scope, false))
	test.check(t, "a member's indexer", net.sponsorDevice.sidecarId, enclaveKeeperNoAdmin)
	desktop := net.device("owner desktop", net.ownerMemberId)
	net.admitDevice(net.owner, desktop, 0)
	test.check(t, "the Owner's other device", desktop.sidecarId, enclaveKeeperThereNotOn)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(desktop, scope, false))
	test.check(t, "the Owner's indexer", desktop.sidecarId, "")
}

// A standing nobody can read refuses the device in words of its own, never as one that isn't always on.
func TestEnclaveKeeperHostUnreadStanding(t *testing.T) {
	test := newTestEnclaveKeeperHost(t, false, false)
	here := test.net.sponsorDevice.sidecarId
	test.launch.store.settings.AlwaysOn = true
	read := test.EnclaveKeeperHost.state
	for _, state := range []func() (*ConfigState, error){
		func() (*ConfigState, error) { return nil, ErrSidecarNoIdentity },
		func() (*ConfigState, error) { return nil, nil },
	} {
		test.EnclaveKeeperHost.state = state
		test.check(t, "a record that can't be read", here, enclaveKeeperUnread)
	}
	test.EnclaveKeeperHost.state = read
	if _, err := test.ObserveEnclaveKeeper(t.Context(), testConfigId("another network"), here); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatalf("answered for another network: %v", err)
	}
	test.offline = true
	test.check(t, "no launch host", here, enclaveKeeperUnread)
	test.offline = false
	test.check(t, "the record read again", here, "")
	// a launch host that knows nothing of keepers
	test.launch.host = test.testEnclaveLaunch
	test.check(t, "a host with no evidence", here, enclaveKeeperUnread)
}

// The review names what the enclave has reserved and what a month costs. Either may be unknown, which holds nothing up,
// and a confirmation asks for neither again.
func TestEnclaveKeeperHostSpending(t *testing.T) {
	test := newTestEnclaveKeeperHost(t, false, false)
	test.launch.store.settings.AlwaysOn = true
	here := test.net.sponsorDevice.sidecarId
	plan := func(choice string) *EnclaveKeeperReview {
		t.Helper()
		review, err := test.settings.Plan(t.Context(), test.file.EnclaveId, choice)
		if err != nil || !review.Eligible {
			t.Fatalf("%s: %+v, %v", choice, review, err)
		}
		return review
	}
	if review := plan("off"); !review.CommitmentKnown || review.CommitmentNanoUsd != 3_600_000_000 || review.MonthNanoUsd != 0 {
		t.Fatalf("an enclave whose next start reserves nothing: %+v", review)
	}
	test.leftErr, test.hour = ErrSidecarNoIdentity, 0
	if review := plan(here.String()); review.CommitmentKnown || review.CommitmentNanoUsd != 0 || review.MonthNanoUsd != 0 {
		t.Fatalf("a ledger and a broker that don't answer: %+v", review)
	}
	test.leftErr, test.hour = nil, 6_000_000
	review := plan(here.String())
	if !review.CommitmentKnown || review.CommitmentNanoUsd != 3_600_000_000 || review.MonthNanoUsd != 4_320_000_000 {
		t.Fatalf("a kept enclave's month: %+v", review)
	}
	asked := test.lefts
	if err := test.settings.Confirm(t.Context(), *review, SidecarActConfirmed); err != nil || test.lefts != asked {
		t.Fatalf("confirm: %v, the ledger asked %d times more", err, test.lefts-asked)
	}
	test.checkWrite(t, &here)
}

// The launch host `ur daemon` and the apps install answers with this device's own evidence.
func TestEnclaveKeeperHostIsInstalledWithTheProvisioner(t *testing.T) {
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Enclave = DefaultEnclaveSettings()
	device := newTestRunningSidecar(t, newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore()), nil, settings)
	store, err := device.EnclaveSettingsStore()
	if err != nil {
		t.Fatal(err)
	}
	// a source of rooms says nothing of keepers, and is asked for no room here
	source := struct{ EnclaveProvisionSource }{}
	remove, err := device.InstallEnclaveProvisioner(source, &EnclaveLifecycle{
		Sidecar: device, Store: store, Keeper: &EnclaveKeeper{Store: store, Clock: device.clock},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	launch, err := device.EnclaveLauncher()
	if err != nil {
		t.Fatal(err)
	}
	host, ok := launch.host.(*EnclaveProvisioner)
	if !ok || host.EnclaveKeeperHost == nil || host.EnclaveKeeperHost.store != store {
		t.Fatalf("the installed launch host is %T with no evidence of its own", launch.host)
	}
	// a device with no network yet has no standing to read
	if seen, err := host.ObserveEnclaveKeeper(t.Context(), testConfigId("network"), testConfigId("device")); seen != nil || err == nil {
		t.Fatalf("a device outside any network answered %+v, %v", seen, err)
	}
	if _, known := host.EnclaveCommitment(t.Context(), testConfigId("network"), testConfigId("enclave")); known {
		t.Fatal("a device outside any network knows an enclave's month")
	}
}
