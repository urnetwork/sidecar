//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// The daemon's two price comparisons (daemon_cloud_offers.go): the person's own app alone, only when asked, on the
// network the call names, and never past the session that asked.

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// The two reads with synthetic prices, and what each was asked.
type testCloudComparisons struct {
	questions []CloudPlanArgs
	regions   []CloudRegionOffer
	offers    []CloudEnclaveOffer
	err       error
	// runs inside a read
	during func(ctx context.Context)
}

// Keeps the question, and answers the error set for it.
func (self *testCloudComparisons) ask(ctx context.Context, question CloudPlanArgs) error {
	self.questions = append(self.questions, question)
	if self.during != nil {
		self.during(ctx)
	}
	return self.err
}

// The synthetic regions, or none with the error.
func (self *testCloudComparisons) Regions(ctx context.Context, question CloudPlanArgs) ([]CloudRegionOffer, error) {
	return self.regions, self.ask(ctx, question)
}

// The synthetic offers, or none with the error.
func (self *testCloudComparisons) EnclaveOffers(ctx context.Context, request CloudPlanArgs) ([]CloudEnclaveOffer, error) {
	return self.offers, self.ask(ctx, request)
}

// One proven row of each comparison.
func newTestCloudComparisons() *testCloudComparisons {
	return &testCloudComparisons{
		regions: []CloudRegionOffer{{Region: "us-east-2", HourNanoUsd: 23_000_000, RoundTripMicros: 41_000, Label: ComputeLabelAp, Holder: "AWS", Disclosure: "synthetic", Preferred: true}},
		offers:  []CloudEnclaveOffer{{Cloud: CloudGcp, Region: "us-central1", Shape: "cpu-2", Label: ComputeLabelAp, Holder: "Google", Disclosure: "synthetic", HourNanoUsd: 2_100}},
	}
}

// The comparisons' methods by name. The pid 200 is a harness's.
func testCloudComparisonMethods(comparisons DaemonCloudComparisons) map[string]*DaemonMethod {
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonCloudMethods(&DaemonCloudBackends{
		Comparisons: func(*Sidecar) (DaemonCloudComparisons, error) { return comparisons, nil },
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool {
			return call.Hello.PeerPid <= 0 || call.Hello.PeerPid == 200
		},
	}) {
		methods[method.Name] = method
	}
	return methods
}

// The two methods with what a person chose, and what the wizard is asked for it.
var testCloudComparisonAsks = []struct {
	name     string
	params   string
	question CloudPlanArgs
}{
	{
		name:     DaemonMethodCloudRegions,
		params:   `{"network":"n","cloud":"aws","kind":"agents_enclave","shape":"cpu-2","data_disk_gib":20}`,
		question: CloudPlanArgs{Cloud: CloudAws, Kind: CloudKindAgentsEnclave, Shape: "cpu-2", DataDiskGiB: 20},
	},
	{
		name:     DaemonMethodCloudEnclaveOffers,
		params:   `{"network":"n","kind":"agents_enclave","shape":"cpu-2","data_disk_gib":20}`,
		question: CloudPlanArgs{Kind: CloudKindAgentsEnclave, Shape: "cpu-2", DataDiskGiB: 20},
	},
}

// A confirmed call of the person's own app.
func testCloudComparisonCall(params string) *DaemonCall {
	return &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 100}, Params: json.RawMessage(params), Network: testNetworkId.String(),
		NetworkId: testNetworkId, Sidecar: &Sidecar{}, Confirmed: true, SessionDone: make(chan struct{}),
	}
}

// Each comparison asks the wizard once, for what the app named, and answers its rows.
func TestDaemonCloudComparisonsAnswerThePerson(t *testing.T) {
	comparisons := newTestCloudComparisons()
	methods := testCloudComparisonMethods(comparisons)
	for i, want := range []any{comparisons.regions, comparisons.offers} {
		ask := testCloudComparisonAsks[i]
		method := methods[ask.name]
		if method == nil || !method.Confirm || !method.Network {
			t.Fatalf("%s is no confirmed act on a network", ask.name)
		}
		rows, err := method.Handler(t.Context(), testCloudComparisonCall(ask.params))
		if err != nil || !reflect.DeepEqual(rows, want) {
			t.Errorf("%s answered %v, %v", ask.name, rows, err)
		}
		if last := comparisons.questions[len(comparisons.questions)-1]; !reflect.DeepEqual(last, ask.question) {
			t.Errorf("%s asked for %+v", ask.name, last)
		}
	}
}

// Neither listing the clouds nor anything but the person's own confirmed ask compares.
func TestDaemonCloudComparisonsRefuseOthers(t *testing.T) {
	comparisons := newTestCloudComparisons()
	methods := testCloudComparisonMethods(comparisons)
	for _, ask := range testCloudComparisonAsks {
		for name, edit := range map[string]func(call *DaemonCall){
			"not asked for":        func(call *DaemonCall) { call.Confirmed = false },
			"a hook's session":     func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook },
			"an agent's session":   func(call *DaemonCall) { call.Agent = &SidecarAgent{} },
			"an agent's claim":     func(call *DaemonCall) { call.Hello.Agent = "agent" },
			"a container":          func(call *DaemonCall) { call.Hello.fromContainer = true },
			"a harness":            func(call *DaemonCall) { call.Hello.PeerPid = 200 },
			"an unnamed process":   func(call *DaemonCall) { call.Hello.PeerPid = 0 },
			"a network not hosted": func(call *DaemonCall) { call.Sidecar = nil },
		} {
			call := testCloudComparisonCall(ask.params)
			edit(call)
			if rows, err := methods[ask.name].Handler(t.Context(), call); rows != nil || !errors.Is(err, ErrDaemonCloudPersonOnly) {
				t.Errorf("%s for %s: %v, %v", ask.name, name, rows, err)
			}
		}
		for name, params := range map[string]string{
			"an account": `{"network":"n","kind":"agents_enclave","shape":"cpu-2","account":"a"}`,
			"a region":   `{"network":"n","kind":"agents_enclave","shape":"cpu-2","region":"us-east-2"}`,
		} {
			if rows, err := methods[ask.name].Handler(t.Context(), testCloudComparisonCall(params)); rows != nil || err == nil {
				t.Errorf("%s took %s: %v, %v", ask.name, name, rows, err)
			}
		}
	}
	if len(comparisons.questions) != 0 {
		t.Errorf("a refused call compared %+v", comparisons.questions)
	}
}

// A comparison with a part missing answers no part, and one whose app left stops and answers nothing.
func TestDaemonCloudComparisonsAnswerAllOrNothing(t *testing.T) {
	for _, ask := range testCloudComparisonAsks {
		comparisons := newTestCloudComparisons()
		methods := testCloudComparisonMethods(comparisons)
		comparisons.err = ErrCloudEnclaveEvidence
		if rows, err := methods[ask.name].Handler(t.Context(), testCloudComparisonCall(ask.params)); rows != nil || CloudErrorCode(err) != CloudCodeNotOffered {
			t.Errorf("%s with a missing proof: %v, %v", ask.name, rows, err)
		}
		comparisons.err, comparisons.regions, comparisons.offers = nil, nil, nil
		if rows, err := methods[ask.name].Handler(t.Context(), testCloudComparisonCall(ask.params)); rows != nil || CloudErrorCode(err) != CloudCodeNotOffered {
			t.Errorf("%s with no row: %v, %v", ask.name, rows, err)
		}
		comparisons = newTestCloudComparisons()
		methods = testCloudComparisonMethods(comparisons)
		session := make(chan struct{})
		comparisons.during = func(ctx context.Context) {
			close(session)
			<-ctx.Done()
		}
		call := testCloudComparisonCall(ask.params)
		call.SessionDone = session
		if rows, err := methods[ask.name].Handler(t.Context(), call); rows != nil || err == nil {
			t.Errorf("%s for an app that left: %v, %v", ask.name, rows, err)
		}
	}
}

// The daemon asks the network's own wizard, whose checks of the device stand: one with no enrollment compares nothing.
func TestDaemonCloudComparisonsKeepTheWizardsChecks(t *testing.T) {
	wizard := testRegionWizard(t)
	asked := 0
	for _, method := range DaemonCloudMethods(&DaemonCloudBackends{
		Wizard: func(*Sidecar) (*CloudWizard, error) {
			asked += 1
			return wizard, nil
		},
		UnderHarness: func(context.Context, *DaemonCall) bool { return false },
	}) {
		for _, ask := range testCloudComparisonAsks {
			if method.Name != ask.name {
				continue
			}
			if rows, err := method.Handler(t.Context(), testCloudComparisonCall(ask.params)); rows != nil || CloudErrorCode(err) != CloudCodeNotOffered {
				t.Errorf("%s on a device with no enrollment: %v, %v", ask.name, rows, err)
			}
		}
	}
	if asked != 2 {
		t.Errorf("the wizard was asked for %d times", asked)
	}
}
