package controller

// Whether credits are on sale (BAL-M12-07; DESIGN-COMPUTE §9.5, Q-BAL-13): closed while no service that can spend
// credit is registered, closed while none registered says the network may use it or each that would fails, and open
// once one says yes; a second registration of a name, an empty name and a nil service panic.

import (
	"context"
	"errors"
	"slices"
	"testing"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// A service whose answer a test sets, for the networks it names.
type testSpendableService struct {
	networkIds map[operator.Id]bool
	err        error
}

func (self *testSpendableService) Spendable(env operator.Env, ctx context.Context, networkId operator.Id) (bool, error) {
	return self.networkIds[networkId], self.err
}

// Empties the registry for the test, putting back what stood after it.
func testComputeSalesRegistry(t *testing.T) {
	computeSpendableServicesLock.Lock()
	saved := computeSpendableServices
	computeSpendableServices = map[string]ComputeSpendableService{}
	computeSpendableServicesLock.Unlock()
	t.Cleanup(func() {
		computeSpendableServicesLock.Lock()
		defer computeSpendableServicesLock.Unlock()
		computeSpendableServices = saved
	})
}

// One source of several services' answers, and the reads it had.
type testSpendableSource struct {
	spendables map[operator.Id]map[string]bool
	uses       []ComputeSalesUse
	err        error
}

func (self *testSpendableSource) Spendable(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) (map[string]bool, error) {
	self.uses = append(self.uses, use)
	return self.spendables[networkId], self.err
}

// One service whose answer is the source's.
type testSourcedService struct {
	source *testSpendableSource
	name   string
}

func (self *testSourcedService) Spendable(env operator.Env, ctx context.Context, networkId operator.Id) (bool, error) {
	spendable, err := self.source.Spendable(env, ctx, networkId, ComputeSalesPay)
	return spendable[self.name], err
}

func (self *testSourcedService) Source() (ComputeSpendableSource, string) {
	return self.source, self.name
}

// Three services of one source are one read for a page or a payment, any of them opens sales, a failed read opens
// nothing, no network asks nothing, and a network that isn't made yet is asked about as one id, whoever asks.
func TestComputeSalesReadOneSourceOnce(t *testing.T) {
	testComputeSalesRegistry(t)
	env, ctx := newTestLedgerEnv(), context.Background()
	open, closed := operator.Id{1}, operator.Id{2}
	source := &testSpendableSource{spendables: map[operator.Id]map[string]bool{
		open: {"web_search": true}, closed: {}, ComputeSalesNewNetworkId: {"inference": true}}}
	for _, name := range []string{"enclaves", "inference", "web_search"} {
		RegisterComputeSpendableService(name, &testSourcedService{source: source, name: name})
	}
	if !ComputeSalesOpen(env, ctx, open) || !ComputeSalesShown(env, ctx, open) || ComputeSalesOpen(env, ctx, closed) {
		t.Fatal("sales do not follow the source")
	}
	if !ComputeSalesOpenForNew(env, ctx) || !ComputeSalesShownForNew(env, ctx) {
		t.Fatal("sales to a network that isn't made yet do not follow the source")
	}
	if want := []ComputeSalesUse{ComputeSalesPay, ComputeSalesShow, ComputeSalesPay, ComputeSalesPay, ComputeSalesShow}; !slices.Equal(source.uses, want) {
		t.Fatalf("the source was read as %v, want %v", source.uses, want)
	}
	source.uses = nil
	if ComputeSalesOpen(env, ctx, operator.Id{}) || len(source.uses) != 0 {
		t.Fatal("no network asked a question")
	}
	source.err = errors.New("unread")
	if ComputeSalesOpen(env, ctx, open) || ComputeSalesShown(env, ctx, open) || ComputeSalesOpenForNew(env, ctx) {
		t.Fatal("a failed read opened sales")
	}
}

// A spendable service that the Compute plans promise.
type testPromisedService struct {
	testSpendableService
	planNetworkIds map[operator.Id]bool
	planErr        error
	uses           []ComputeSalesUse
}

func (self *testPromisedService) RunsWithPlan(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) (bool, error) {
	self.uses = append(self.uses, use)
	return self.planNetworkIds[networkId], self.planErr
}

// The plans are sold on the word of the service they promise and on no other's: web search and a remote model that can
// spend credit sell credit alone, an enclave that runs sells the plans, also to a network whose own rules let it spend
// none there, and a failed answer sells none.
func TestComputePlanSalesFollowTheServiceTheyPromise(t *testing.T) {
	testComputeSalesRegistry(t)
	env, ctx := newTestLedgerEnv(), context.Background()
	networkId, other := operator.Id{1}, operator.Id{2}
	spendable := map[operator.Id]bool{networkId: true}
	RegisterComputeSpendableService(ComputeSpendableWebSearch, &testSpendableService{networkIds: spendable})
	RegisterComputeSpendableService("inference", &testSpendableService{networkIds: spendable})
	plans := func(label string, want bool) {
		t.Helper()
		if open, shown := ComputePlanSalesOpen(env, ctx, networkId), ComputePlanSalesShown(env, ctx, networkId); open != want || shown != want {
			t.Fatalf("%s: the plans open %t and shown %t, want %t", label, open, shown, want)
		}
	}
	plans("no enclave service", false)
	enclaves := &testPromisedService{planNetworkIds: map[operator.Id]bool{}}
	RegisterComputeSpendableService("enclaves", enclaves)
	plans("no enclave can run", false)
	if !ComputeSalesOpen(env, ctx, networkId) {
		t.Fatal("credit waits for enclaves")
	}
	enclaves.planNetworkIds[networkId] = true
	enclaves.planNetworkIds[operator.Id{}] = true
	enclaves.uses = nil
	plans("an enclave can run", true)
	if want := []ComputeSalesUse{ComputeSalesPay, ComputeSalesShow}; !slices.Equal(enclaves.uses, want) {
		t.Fatalf("asked as %v, want %v", enclaves.uses, want)
	}
	if ComputePlanSalesOpen(env, ctx, other) || ComputePlanSalesOpen(env, ctx, operator.Id{}) {
		t.Fatal("the plans are sold to a network nothing answered for")
	}
	enclaves.planErr = errors.New("unread")
	plans("a failed answer", false)
}

// Web search alone sells credit to a person and none by x402, where an agent or a program pays: neither for a network nor
// with one that is made by the payment. A remote model or an enclave opens x402 again, and with nothing open the refusal
// is everybody's.
func TestComputeSalesByX402(t *testing.T) {
	testComputeSalesRegistry(t)
	env, ctx := newTestLedgerEnv(), context.Background()
	networkId := testComputeLotNetworkId
	source := &testSpendableSource{spendables: map[operator.Id]map[string]bool{}}
	for _, name := range []string{"enclaves", "inference", ComputeSpendableWebSearch} {
		RegisterComputeSpendableService(name, &testSourcedService{source: source, name: name})
	}
	settings := model.DefaultComputeLedgerSettings()
	for _, test := range []struct {
		label  string
		opens  []string
		person bool
		want   ComputeCheckoutRefusal
	}{
		{label: "nothing", want: ComputeCheckoutRefusalSalesClosed},
		{label: "web search alone", opens: []string{ComputeSpendableWebSearch}, person: true, want: ComputeCheckoutRefusalAgentSalesClosed},
		{label: "web search and a remote model", opens: []string{ComputeSpendableWebSearch, "inference"}, person: true},
		{label: "enclaves", opens: []string{"enclaves"}, person: true},
	} {
		opens := map[string]bool{}
		for _, name := range test.opens {
			opens[name] = true
		}
		source.spendables = map[operator.Id]map[string]bool{networkId: opens, ComputeSalesNewNetworkId: opens}
		if open := ComputeSalesOpen(env, ctx, networkId); open != test.person {
			t.Errorf("%s: open to a person %t, want %t", test.label, open, test.person)
		}
		for _, use := range []ComputeSalesUse{ComputeSalesPay, ComputeSalesShow} {
			if refusal := ComputeX402SalesRefusal(env, ctx, networkId, use); refusal != test.want {
				t.Errorf("%s: x402 is refused %q, want %q", test.label, refusal, test.want)
			}
		}
		if open := test.want == ""; ComputeSalesOpenForNew(env, ctx) != open || ComputeSalesShownForNew(env, ctx) != open {
			t.Errorf("%s: a payment that makes its network finds x402 open %t", test.label, !open)
		}
		// before a payment: refused with the code and with no limit read, or on to the limits, which this database refuses
		answer, err := ComputeX402Check(env, ctx, settings, networkId, ComputeX402StepNanoUsd)
		if test.want == "" {
			if !errors.Is(err, errTestLedgerDbRefused) {
				t.Errorf("%s: the limits weren't asked: %+v %v", test.label, answer, err)
			}
		} else if err != nil || answer.Allowed || answer.Code() != string(test.want) {
			t.Errorf("%s: the check before a payment: %+v %v", test.label, answer, err)
		}
	}
}

func TestComputeSalesClosedUntilAServiceRegisters(t *testing.T) {
	testComputeSalesRegistry(t)
	env := newTestLedgerEnv()
	ctx := context.Background()
	open, closed := operator.Id{1}, operator.Id{2}
	if ComputeSalesOpen(env, ctx, open) {
		t.Fatal("sales open with no service registered")
	}
	// a service that fails, and one that says no, keep sales closed
	RegisterComputeSpendableService("enclaves", &testSpendableService{networkIds: map[operator.Id]bool{open: true}, err: errors.New("unread")})
	RegisterComputeSpendableService("web_search", &testSpendableService{networkIds: map[operator.Id]bool{}})
	if ComputeSalesOpen(env, ctx, open) {
		t.Fatal("sales open on a failing service's word")
	}
	// one that says yes for a network opens sales for it alone
	RegisterComputeSpendableService("inference", &testSpendableService{networkIds: map[operator.Id]bool{open: true}})
	if !ComputeSalesOpen(env, ctx, open) || ComputeSalesOpen(env, ctx, closed) {
		t.Fatal("sales do not follow the service that can spend")
	}
	for label, register := range map[string]func(){
		"twice":   func() { RegisterComputeSpendableService("inference", &testSpendableService{}) },
		"no name": func() { RegisterComputeSpendableService("", &testSpendableService{}) },
		"nil":     func() { RegisterComputeSpendableService("fetch", nil) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s registered", label)
				}
			}()
			register()
		}()
	}
}
