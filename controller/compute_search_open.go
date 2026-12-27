// Whether web search is open for a network now, in the broker's own word (DESIGN-COMPUTE §21.9). GET api/compute/terms
// answers it beside the clause, and a device sends no search before it says yes, since a question the broker then
// refuses has already reached the gateway. The broker's word is the one that credit is sold on (compute_sales.go): the
// service registered as web_search answers by the checks a search's admission passes, but for the network's own
// acceptance of the clause, which whoever asks here has read before. No such service, an error and no answer are a no.

package controller

import (
	"context"

	operator "github.com/urnetwork/operator-core"
)

// The name web search registers under (RegisterComputeSpendableService).
const ComputeSpendableWebSearch = "web_search"

// Whether networkId's searches would be admitted now, its clause accepted (see the file header).
func ComputeSearchOpen(env operator.Env, ctx context.Context, networkId operator.Id) bool {
	service := func() ComputeSpendableService {
		computeSpendableServicesLock.Lock()
		defer computeSpendableServicesLock.Unlock()
		return computeSpendableServices[ComputeSpendableWebSearch]
	}()
	if service == nil {
		return false
	}
	open, err := service.Spendable(env, ctx, networkId)
	return err == nil && open
}
