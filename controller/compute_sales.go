// Whether credits are on sale (DESIGN-COMPUTE §9.5, Q-BAL-13; BAL-M12-07): the stores' products, `ur compute buy` and
// the apps' purchase sheets open only once a service the network may use can spend credit, a remote model, web search
// or an enclave shape, since credit nothing can spend brings refunds and support work and a store expects what an app
// sells to be usable in it (CO-41). The ledger and its products ship closed and open the day a gate passes.
//
// Each such service registers what it answers for a network from its own file at init: INFER whether the network may
// use a remote model (C§6.3), SRCH whether it may search (C§21.9), ENC whether it may run an enclave shape (C§11.5):
// computeservice's inference_sales.go, search_sales.go and enclave_sales.go, whose broker answers and which a program
// that sells links. With none registered, sales are closed for every network; one service whose answer fails counts as
// closed for it, and sales open on any other that says yes.
//
// Two questions, and no other way to ask before a sale: ComputeSalesOpen before anything that starts a payment, and
// ComputeSalesShown for a page that shows prices. The Compute plans have their own pair, ComputePlanSalesOpen and
// ComputePlanSalesShown (owner decisions 1533 and 1559): a plan promises its network an enclave for its mail, so it is
// sold once an enclave can run and may be given that mail, and not while only a remote model or web search can spend
// credit. Pay as you go goes with credit. Closed stops what is new. What was paid, or was opened while sales stood open,
// is credited whatever the answer is when its payment arrives, so nothing that books a payment asks here.
// A payment by x402 asks ComputeX402SalesRefusal instead, since no person may be there. ComputeSpendableNow sells
// nothing: it keeps apart no from not known, for how long credit couldn't be spent (compute_credit_closed.go).

package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	operator "github.com/urnetwork/operator-core"
)

// A service that can spend a network's credit: a remote model, web search or an enclave shape.
type ComputeSpendableService interface {
	// Whether networkId may use the service now, so that credit bought for it can be spent.
	Spendable(env operator.Env, ctx context.Context, networkId operator.Id) (bool, error)
}

// What an answer is for, which says how old it may be.
type ComputeSalesUse int

const (
	// A payment that starts now: an answer under a minute old.
	ComputeSalesPay ComputeSalesUse = 0
	// A price page: an older answer too, while a newer one is asked for.
	ComputeSalesShow ComputeSalesUse = 1
)

// A service that a Compute plan promises, the enclaves (DESIGN-COMPUTE §48.5).
type ComputePlanService interface {
	ComputeSpendableService
	// Whether it can run for networkId once the network holds a plan, as far as use allows. What only the network's own
	// rules or its missing plan keep from running does not count against it.
	RunsWithPlan(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) (bool, error)
}

// Where several services' answers stand together, read once for a question.
type ComputeSpendableSource interface {
	// The names of the services networkId may spend credit on now, as far as use allows.
	Spendable(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) (map[string]bool, error)
}

// A service whose answer is read with others' from one source.
type ComputeSpendableSourced interface {
	ComputeSpendableService
	// The source, a pointer all of its services share, and the service's name there.
	Source() (source ComputeSpendableSource, name string)
}

// What a source fails with where it read that no broker answers at all: nothing can be spent then, on any service. Any
// other error leaves it unknown.
var ErrComputeSpendableNowhere = errors.New("compute sales: no broker answers")

// Whether a network can spend credit, where what can't be told matters.
type ComputeSpendable int

const (
	// It couldn't be read, or this program links no service that says.
	ComputeSpendableUnknown ComputeSpendable = 0
	// On one service at least.
	ComputeSpendableYes ComputeSpendable = 1
	// On none: each service said so.
	ComputeSpendableNo ComputeSpendable = 2
)

var (
	computeSpendableServicesLock sync.Mutex
	computeSpendableServices     = map[string]ComputeSpendableService{}
)

// Registers a service by its name (inference, web_search, enclaves), from its area's own file at init. A nil service,
// an empty name and a name registered twice panic: a build that registers wrongly does not start.
func RegisterComputeSpendableService(name string, service ComputeSpendableService) {
	if name == "" || service == nil {
		panic("compute sales: a spendable service is named and given")
	}
	computeSpendableServicesLock.Lock()
	defer computeSpendableServicesLock.Unlock()
	if _, ok := computeSpendableServices[name]; ok {
		panic(fmt.Sprintf("compute sales: the service %s registered twice", name))
	}
	computeSpendableServices[name] = service
}

// The names of the registered services in name order, which a program that sells holds to the three of this file's
// header.
func ComputeSpendableServiceNames() []string {
	computeSpendableServicesLock.Lock()
	defer computeSpendableServicesLock.Unlock()
	return slices.Sorted(maps.Keys(computeSpendableServices))
}

// The registered services, by name.
func computeSpendableServicesRegistered() map[string]ComputeSpendableService {
	computeSpendableServicesLock.Lock()
	defer computeSpendableServicesLock.Unlock()
	return maps.Clone(computeSpendableServices)
}

// Whether credits are on sale for networkId (Q-BAL-13), for a payment that starts now: open once any registered service
// says the network may use it, closed while none is registered or none says yes. A service whose answer fails counts as
// no.
func ComputeSalesOpen(env operator.Env, ctx context.Context, networkId operator.Id) bool {
	return computeSales(env, ctx, networkId, ComputeSalesPay)
}

// Whether a price page shows networkId credits on sale: as ComputeSalesOpen, but a source may answer with what it
// last knew while it asks again. Never a payment's question.
func ComputeSalesShown(env operator.Env, ctx context.Context, networkId operator.Id) bool {
	return computeSales(env, ctx, networkId, ComputeSalesShow)
}

// The network nobody has: the id under which the services are asked about a network that isn't made yet. One for all of
// them, so whoever asks without an account asks one question.
var ComputeSalesNewNetworkId = operator.Id{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// Whether the Compute plans are on sale for networkId, for a plan that is bought or changed now: once a service that a
// plan promises says that it can run for the network, and closed while none is registered or its answer fails. A plan
// that already runs goes on and renews whatever the answer is: nothing that renews one asks.
func ComputePlanSalesOpen(env operator.Env, ctx context.Context, networkId operator.Id) bool {
	return computePlanSales(env, ctx, networkId, ComputeSalesPay)
}

// Whether a price page shows networkId the plans on sale, as ComputeSalesShown does credit. For a page without an
// account networkId is ComputeSalesNewNetworkId.
func ComputePlanSalesShown(env operator.Env, ctx context.Context, networkId operator.Id) bool {
	return computePlanSales(env, ctx, networkId, ComputeSalesShow)
}

func computePlanSales(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) bool {
	if networkId == (operator.Id{}) {
		return false
	}
	for _, service := range computeSpendableServicesRegistered() {
		if promised, ok := service.(ComputePlanService); ok {
			if runs, err := promised.RunsWithPlan(env, ctx, networkId, use); err == nil && runs {
				return true
			}
		}
	}
	return false
}

// Why no credit is sold to networkId by x402 now, empty where it is: sales_closed while nothing can spend it, and
// agent_sales_closed while web search alone can. x402 is how an agent or another program pays, and web search takes a
// person, who accepts its terms, so what a program bought then might be credit that nobody can spend. Once a remote model
// or an enclave can spend credit too, it is sold again.
func ComputeX402SalesRefusal(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) ComputeCheckoutRefusal {
	needsNoPerson := func(name string) bool { return name != ComputeSpendableWebSearch }
	switch {
	case computeSpendableOn(env, ctx, networkId, use, needsNoPerson) == ComputeSpendableYes:
		return ""
	case computeSales(env, ctx, networkId, use):
		return ComputeCheckoutRefusalAgentSalesClosed
	}
	return ComputeCheckoutRefusalSalesClosed
}

// Whether x402 sells credit in a payment that makes its network, an agent's without an account: whether a personal
// network with nothing yet could spend it now. A service that can't say it of such a network says no.
func ComputeSalesOpenForNew(env operator.Env, ctx context.Context) bool {
	return ComputeX402SalesRefusal(env, ctx, ComputeSalesNewNetworkId, ComputeSalesPay) == ""
}

// ComputeSalesOpenForNew for a page that offers it.
func ComputeSalesShownForNew(env operator.Env, ctx context.Context) bool {
	return ComputeX402SalesRefusal(env, ctx, ComputeSalesNewNetworkId, ComputeSalesShow) == ""
}

// Whether networkId can spend credit on anything now, by an answer as fresh as a payment's.
func ComputeSpendableNow(env operator.Env, ctx context.Context, networkId operator.Id) ComputeSpendable {
	return computeSpendable(env, ctx, networkId, ComputeSalesPay)
}

// See ComputeSalesOpen and ComputeSalesShown: what isn't known is closed.
func computeSales(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) bool {
	return computeSpendable(env, ctx, networkId, use) == ComputeSpendableYes
}

// On any of the services.
func computeSpendable(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse) ComputeSpendable {
	return computeSpendableOn(env, ctx, networkId, use, func(name string) bool { return true })
}

// Asks the services for networkId in name order, each source once; a yes counts where counts says so of the service.
// No network is none's.
func computeSpendableOn(env operator.Env, ctx context.Context, networkId operator.Id, use ComputeSalesUse, counts func(name string) bool) ComputeSpendable {
	if networkId == (operator.Id{}) {
		return ComputeSpendableUnknown
	}
	type answer struct {
		spendables map[string]bool
		err        error
	}
	services := computeSpendableServicesRegistered()
	unknown := len(services) == 0
	sourceAnswers := map[ComputeSpendableSource]*answer{}
	for _, serviceName := range slices.Sorted(maps.Keys(services)) {
		service := services[serviceName]
		var spendable bool
		var err error
		if sourced, ok := service.(ComputeSpendableSourced); ok {
			source, name := sourced.Source()
			read := sourceAnswers[source]
			if read == nil {
				read = &answer{}
				read.spendables, read.err = source.Spendable(env, ctx, networkId, use)
				sourceAnswers[source] = read
			}
			spendable, err = read.spendables[name], read.err
		} else {
			spendable, err = service.Spendable(env, ctx, networkId)
		}
		switch {
		case err == nil && spendable && counts(serviceName):
			return ComputeSpendableYes
		case err != nil && !errors.Is(err, ErrComputeSpendableNowhere):
			unknown = true
		}
	}
	if unknown {
		return ComputeSpendableUnknown
	}
	return ComputeSpendableNo
}
