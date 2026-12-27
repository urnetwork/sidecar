//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The one source of cloud computers does all three things a person asks of it, in every host that has it: the apps and
// `ur` on a computer or a phone, and ur.io's page, which this file is built for too. The server, the policy and the
// broker are scripted.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device whose launcher holds the source as provisionHost installs it, with what the server sells and what the signed
// policy pins as the test says.
type testOneWay struct {
	device *Sidecar
	host   *EnclaveProvisioner
	source *enclaveBrokerSource
	shapes []*EnclaveShape
	line   string
	// the fetches of a policy
	fetched int
}

func newTestOneWay(t *testing.T) *testOneWay {
	t.Helper()
	settings := DefaultSidecarSettings()
	settings.Enclave.Client.Provision = EnclaveBrokerProvision
	device := &Sidecar{settings: settings, clock: NewRealClock(), identity: &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId()}}
	test := &testOneWay{device: device}
	store := &EnclaveSettingsStore{}
	test.source = &enclaveBrokerSource{
		device: device, clock: device.clock, store: store,
		policy: func() (*ComputePolicy, error) {
			if test.line == "" {
				return nil, ErrComputePolicyNotCurrent
			}
			return &ComputePolicy{Version: 1, Enclaves: json.RawMessage(test.line)}, nil
		},
		refresh: func(context.Context, ComputeRemoteOperation) error {
			test.fetched += 1
			return nil
		},
		offers: func(context.Context) ([]*EnclaveShape, error) { return test.shapes, nil },
		view: func(context.Context, Id) (*protocol.EnclaveView, error) {
			return nil, errors.New("a first machine asks the broker for none before it")
		},
		state: func() (*ConfigState, error) { return &ConfigState{}, nil },
		reach: func(context.Context) error { return nil },
	}
	test.source.templateRoomProvider = test.source.forTemplates()
	wrapped, err := programImportRoomsAround(device, test.source)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := &EnclaveLifecycle{Sidecar: device, Store: store}
	test.host = &EnclaveProvisioner{EnclaveProvisionSource: wrapped, device: device, store: store, lifecycle: lifecycle, gate: &ComputePolicyGate{}}
	launch := &EnclaveLauncher{
		device: device, store: store, lifecycle: lifecycle, host: test.host,
		check: func(context.Context, string, string) (*ComputeDisclosureVerdict, error) {
			return nil, errors.New("nothing is launched here")
		},
		seal: func(context.Context, *protocol.CanonicalAction, *protocol.CanonicalActionDetail5) (*StoredCanonicalAction, error) {
			return nil, errors.New("nothing is launched here")
		},
	}
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveClientComponentName}, component: &EnclaveClient{launch: launch, settings: settings.Enclave.Client}},
	}})
	return test
}

// The signed policy's line of one image, with what it says of imports.
func testOneWayLine(imports string) string {
	return `{"cathedral":{"dedicated_host":"hotel-synthetic-1","amd_chip_id":"00c41b0000000001","room_images":[{"version":"current","sha256":"` +
		strings.Repeat("4a", 32) + `","payload_root_sha256":"` + strings.Repeat("6b", 32) + `","expires_ms":` +
		strconv.FormatInt(time.Now().Add(time.Hour).UnixMilli(), 10) + imports + `}]}}`
}

// A person makes a cloud computer, installs a template and imports a skill through the same source. Each needs what the
// server sells and the signed policy pins, and nothing else that a build could leave out.
func TestTheOneSourceMakesInstallsAndImports(t *testing.T) {
	ctx, test := t.Context(), newTestOneWay(t)
	review := EnclaveLaunchReview{EnclaveId: NewEnclaveId(), Provider: EnclaveProviderCathedral, Shape: "cpu-2", Role: "agents", Incarnation: 1}

	// nothing is on sale: no machine, no price for a template's, and no policy is fetched for it
	if shapes, err := test.host.EnclaveShapes(ctx); err != nil || len(shapes) != 0 || test.fetched != 0 {
		t.Fatalf("with nothing on sale: %d machines, %v, %d policies fetched", len(shapes), err, test.fetched)
	}
	if _, err := test.host.Quote(ctx, review); !errors.Is(err, ErrEnclaveNoProvider) {
		t.Fatalf("a quote with nothing on sale: %v", err)
	}
	if test.device.ImportsProvided() {
		t.Fatal("a skill is offered without an image that holds one")
	}

	test.shapes = []*EnclaveShape{{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2", HourNanoUsd: 70_000_000}}
	test.line = testOneWayLine(`,"imports":{"skills":["writing"]}`)
	// (1) a cloud computer
	if shapes, err := test.host.EnclaveShapes(ctx); err != nil || len(shapes) != 1 || shapes[0].ShapeId != "cpu-2" {
		t.Errorf("the machines: %+v, %v", shapes, err)
	}
	if quote, err := test.host.Quote(ctx, review); err != nil || quote != (EnclaveLaunchQuote{Provider: EnclaveProviderCathedral, HourNanoUsd: 70_000_000}) {
		t.Errorf("a machine's terms: %+v, %v", quote, err)
	}
	if image, err := test.host.RoomImage(ctx, review); err != nil || image.Version != "current" {
		t.Errorf("its image: %+v, %v", image, err)
	}
	// (2) a template
	provider, err := templateProviderOf(test.device)
	if err != nil || provider != test.source.templateRoomProvider {
		t.Fatalf("the templates' provider: %v, %v", provider, err)
	}
	if found, _, err := (&programTemplateHost{device: test.device}).source(); err != nil || found == nil {
		t.Errorf("the templates' host finds no provider: %v", err)
	}
	if price, err := provider.templateCreatePrice(ctx); err != nil || price != 70_000_000 {
		t.Errorf("the hour of a template's new enclave: %d, %v", price, err)
	}
	// (3) a skill
	imports, err := test.device.programImportServices()
	if err != nil || len(imports.image.skills) != 1 || imports.image.skills[0] != "writing" {
		t.Errorf("the imports' provider: %+v, %v", imports, err)
	}
	if answer := *test.device.EnclaveProvider(); answer != (EnclaveProviderAnswer{Templates: true, Imports: true}) {
		t.Errorf("an app is told %+v", answer)
	}

	// an image that says nothing of imports leaves the other two
	test.line = testOneWayLine("")
	if answer := *test.device.EnclaveProvider(); answer != (EnclaveProviderAnswer{Templates: true}) {
		t.Errorf("with an image that holds no import: %+v", answer)
	}
	if shapes, err := test.host.EnclaveShapes(ctx); err != nil || len(shapes) != 1 {
		t.Errorf("with an image that holds no import: %d machines, %v", len(shapes), err)
	}
	// a policy that is not there is fetched once for the operation, and offers nothing while it does not come
	test.line = ""
	if shapes, err := test.host.EnclaveShapes(ctx); err != nil || len(shapes) != 0 || test.fetched != 1 {
		t.Errorf("without a policy: %d machines, %v, %d policies fetched", len(shapes), err, test.fetched)
	}
}
