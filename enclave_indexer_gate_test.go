//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The network's mail goes to no enclave (§11.10) until its members see it at once and can check the reader themselves:
// neither one of the network's own cloud, nor a brokered one, nor by a designation.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device's own check of the network's reader, installed as an app would install it, on a device with the component that
// every Sidecar registers.
func testInstallIndexerVerification(t *testing.T, device *Sidecar) {
	t.Helper()
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveMailboxComponentName}, component: &enclaveMailboxComponent{}},
	}})
	remove, err := device.InstallEnclaveIndexerVerification(EnclaveIndexerVerification{
		Services: func(ConfigIndexer) ([]protocol.IndexerService, bool) { return nil, false },
		Receives: func(Id) bool { return false },
		Verify: func(ctx context.Context, enclaveId Id, sidecarId Id) (EnclaveIndexerConsent, error) {
			return EnclaveIndexerConsent{}, ErrEnclaveIndexerGrant
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
}

func TestTheNetworksMailGoesToNoEnclaveYet(t *testing.T) {
	if DefaultEnclaveSettings().IndexerMail {
		t.Fatal("an enclave may get the network's mail: every app and ur first show each member IndexerNotice, and install InstallEnclaveIndexerVerification")
	}
	// each half alone keeps it closed
	device := newSidecarBase(nil, cheapKeychainSettings())
	device.settings.Enclave = DefaultEnclaveSettings()
	open := func(what string, want bool) {
		t.Helper()
		if device.enclaveMailOpen() != want {
			t.Fatalf("%s: open is %t", what, !want)
		}
	}
	open("as it is built", false)
	device.settings.Enclave.IndexerMail = true
	open("the setting alone", false)
	testInstallIndexerVerification(t, device)
	open("both", true)
	device.settings.Enclave.IndexerMail = false
	open("the member's own check alone", false)
}

// By a designation: an enclave named by its own id or by its sidecar's gets no mail, and the network's search and an
// ordinary device's mail are as they were.
func TestADesignationGivesNoEnclaveTheNetworksMail(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("the network's enclave")
	incarnation := net.incarnation("the network's incarnation")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(incarnation, enclaveId))
	agents := net.incarnation("an agents' incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(agents, net.member, testConfigId("an agents' enclave")))
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, net.owner.sidecarId)
	device.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()})
	mail, search := protocol.IndexerService_INDEXER_SERVICE_MAIL, protocol.IndexerService_INDEXER_SERVICE_SEARCH
	refused := func(what string, want bool, designation *IndexerDesignation) {
		t.Helper()
		designation.Scope = protocol.IndexerScope_INDEXER_SCOPE_NETWORK
		// one that isn't refused here goes on to the config key, which this device has none of
		err := device.DesignateIndexerSidecar(t.Context(), designation, SidecarActConfirmed, nil)
		if err == nil || errors.Is(err, ErrIndexerEnclaveMail) != want {
			t.Errorf("%s: %v", what, err)
		}
	}
	refused("by its enclave", true, &IndexerDesignation{EnclaveId: &enclaveId, Services: []protocol.IndexerService{search, mail}})
	refused("by its sidecar", true, &IndexerDesignation{SidecarId: incarnation.sidecarId, Services: []protocol.IndexerService{mail}})
	refused("by an agents' enclave's sidecar", true, &IndexerDesignation{SidecarId: agents.sidecarId, Services: []protocol.IndexerService{mail}})
	refused("search alone", false, &IndexerDesignation{EnclaveId: &enclaveId, Services: []protocol.IndexerService{search}})
	devices := &IndexerDesignation{SidecarId: net.sponsorDevice.sidecarId, Services: []protocol.IndexerService{mail}}
	refused("a device's mail", false, devices)
	// with no verified state nothing says whether the sidecar is an enclave's
	device.InstallAuthority(newTestActAuthority())
	if err := device.DesignateIndexerSidecar(t.Context(), devices, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Errorf("before the log says what the sidecar is: %v", err)
	}
}

// By a rented enclave: neither the machine's size, a price nor a request is made, and an agents' enclave is as it was.
func TestARentedEnclaveGetsNoNetworkMail(t *testing.T) {
	test := newTestEnclaveLaunch(t, true)
	test.launch.mailOpen = test.launch.device.enclaveMailOpen
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "indexer"}
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrIndexerEnclaveMail) || !errors.Is(err, ErrEnclaveIndexerUnavailable) {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err := test.launch.IndexerShape(t.Context())
	refused("the size", err)
	_, err = test.launch.Plan(t.Context(), spec)
	refused("the review", err)
	// closed between the review and the yes
	test.launch.mailOpen = func() bool { return true }
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	test.launch.mailOpen = nil
	refused("the start", test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed))
	if test.request != nil || test.done != nil {
		t.Fatal("a refused mail computer was asked for")
	}
	spec.Role = "agents"
	if _, err := test.launch.Plan(t.Context(), spec); err != nil {
		t.Fatalf("an agents' enclave: %v", err)
	}
}

// A start that couldn't end in a computer that receives is refused before a price: with the network's mail off, or before
// the feature that the designation's yes to its mail needs. An agents' enclave asks for neither.
func TestAMailComputerIsNotStartedWhereItCouldNotReceive(t *testing.T) {
	test := newTestEnclaveLaunch(t, true)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "indexer"}
	refused := func(what string, want error) {
		t.Helper()
		if _, err := test.launch.IndexerShape(t.Context()); !errors.Is(err, want) {
			t.Errorf("%s, the size: %v", what, err)
		}
		if _, err := test.launch.Plan(t.Context(), spec); !errors.Is(err, want) {
			t.Errorf("%s, the review: %v", what, err)
		}
	}
	unread := errors.New("api didn't answer")
	test.launch.mailOn = func(context.Context) (bool, error) { return false, nil }
	refused("mail off", ErrMailReceiveNetworkOff)
	test.launch.mailOn = func(context.Context) (bool, error) { return false, unread }
	refused("not known", unread)
	test.launch.mailOn = nil
	refused("nobody to ask", ErrMailReceiveNetworkOff)
	test.launch.mailOn = func(context.Context) (bool, error) { return true, nil }
	if _, err := test.launch.Plan(t.Context(), spec); err != nil {
		t.Fatalf("with mail on: %v", err)
	}

	// an older network, whose log doesn't have the feature yet
	state := test.launch.state
	test.launch.state = func() (*ConfigState, error) { return newTestEnclaveNet(t).log.State(), nil }
	required := &AuthFeatureRequiredError{}
	review := &EnclaveLaunchReview{Role: "indexer", Incarnation: 1}
	if err := test.launch.mailReady(t.Context(), review); !errors.As(err, &required) || required.Feature != AuthFeatureEnclaveMail {
		t.Errorf("without the feature: %v", err)
	}
	// the next incarnation signs no designation, and an agents' enclave none at all
	for _, review := range []*EnclaveLaunchReview{{Role: "indexer", Incarnation: 2}, {Role: "agents", Incarnation: 1}} {
		if err := test.launch.mailReady(t.Context(), review); err != nil {
			t.Errorf("%s, incarnation %d: %v", review.Role, review.Incarnation, err)
		}
	}
	test.launch.state, test.launch.mailOn = state, nil
	spec.Role = "agents"
	if _, err := test.launch.Plan(t.Context(), spec); err != nil {
		t.Fatalf("an agents' enclave with mail off: %v", err)
	}
}

// In the person's own cloud: the create is refused before the cloud is asked for anything.
func TestAnEnclaveInOnesOwnCloudGetsNoNetworkMail(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	params := testCloudEnclaveCreateParams(CloudKindIndexerEnclave).CloudCreateParams
	params.Services = []string{"search", "mail"}
	if _, err := world.currentWizard().Create(t.Context(), &params); CloudErrorCode(err) != CloudCodeNotReleased {
		t.Fatalf("the create: %v", err)
	}
	if world.adapter.count("create") != 0 || world.minter.count() != 0 {
		t.Fatal("a refused create made something")
	}
}
