package controller

// Whether web search is open for a network (compute_search_open.go; DESIGN-COMPUTE §21.9): only on the yes of the
// service registered as web_search, for that network. No service, a failing one and another service's yes are a no.

import (
	"errors"
	"testing"

	operator "github.com/urnetwork/operator-core"
)

func TestComputeSearchOpenOnTheBrokersYesAlone(t *testing.T) {
	testComputeSalesRegistry(t)
	env := newTestLedgerEnv()
	open, closed := operator.Id{1}, operator.Id{2}
	RegisterComputeSpendableService("inference", &testSpendableService{networkIds: map[operator.Id]bool{open: true}})
	if ComputeSearchOpen(env, t.Context(), open) {
		t.Fatal("open on another service's yes")
	}
	search := &testSpendableService{networkIds: map[operator.Id]bool{open: true}}
	RegisterComputeSpendableService(ComputeSpendableWebSearch, search)
	if !ComputeSearchOpen(env, t.Context(), open) || ComputeSearchOpen(env, t.Context(), closed) {
		t.Fatal("not the broker's word for each network")
	}
	search.err = errors.New("no broker answered")
	if ComputeSearchOpen(env, t.Context(), open) {
		t.Fatal("open though the broker did not answer")
	}
}
