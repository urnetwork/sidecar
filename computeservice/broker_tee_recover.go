// Recovery of a TEE hold (QD-1966). Recovery has no submitter, model selection or credentials
// for inference. It can only replay the decision or ask the authenticated billing lookup.
package computeservice

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Reconcile a single operation. This never fetches an instance or invokes a provider.
// A lost acknowledgement of a terminal decision can be repaired without a new quote.
func (self *ComputeEngine) RecoverTeeCharge(ctx context.Context, opKey sidecar.Id) error {
	install := self.deps.Tee
	if install == nil || install.Authority == nil || install.Account == nil || self.deps.Env == nil {
		return errComputeTeePending
	}
	db, err := self.deps.Env.Db()
	if err != nil {
		return err
	}
	row, err := model.ComputeTeeRead(ctx, db, opKey)
	if err != nil {
		return err
	}
	account, err := self.chutesUsdcAccount()
	if err != nil {
		return err
	}
	op, err := computeTeeDecodeOperation(row.Operation, opKey)
	if err != nil || op.grant.pick.terms.account != account.account() {
		return errComputeTeePending
	}
	if row.Finished {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, self.teeBrokerSettings().SettleTimeout)
	defer cancel()
	operations := newComputeTeeOperations(self, db, install)
	broker := &computeTeeBroker{settings: *self.teeBrokerSettings(), now: self.clock.Now, account: account,
		operations: operations, authority: &computeTeeAdmission{installation: install}}
	if len(row.Decision) > 0 {
		stored, decision, err := operations.recorded(ctx, opKey)
		if err != nil || stored != op {
			return errComputeTeePending
		}
		if decision.release {
			return broker.release(ctx, op, decision.accountHeld)
		}
		// Replay only the already authenticated outcome. The billing-id claim and both
		// ledger transitions must agree with the original rows.
		terms := op.grant.pick.terms
		key := computeUsdcRequestRef{account: terms.account, railId: terms.billingScope, requestId: opKey, providerRequestId: decision.usage.RequestId}
		state, err := account.settle(ctx, computeUsdcRequestCharge{key: key, units: decision.units},
			&computeUsdcRequestUsage{key: key, state: decision.usage.State, units: decision.units})
		if err != nil || state != computeUsdcReconcileMatched {
			return errComputeTeePending
		}
		return operations.finish(ctx, op, decision)
	}
	if !row.Dispatched {
		// A dispatch may have won since the first read. Once the grant has expired,
		// lock out new dispatches and recheck the committed disposition.
		if self.clock.Now().Before(op.grant.expires) {
			return errComputeTeePending
		}
		outcome, err := broker.unsent(ctx, op, operations.settings.TeeRecoverAfter)
		if err != nil {
			return err
		}
		decision, err := outcome.encode()
		if err != nil {
			return err
		}
		if err := model.ComputeTeeCancelBeforeDispatch(ctx, db, opKey, row.Operation, decision, self.clock.Now()); err != nil {
			return err
		}
		return broker.release(ctx, op, outcome.accountHeld)
	}
	_, err = broker.settle(ctx, op, "")
	if errors.Is(err, errComputeTeeUnserved) {
		return nil
	}
	if err != nil && !self.clock.Now().Before(op.grant.issued.Add(operations.settings.OpReleaseAfter)) {
		// nobody will say any more what it used, and no one is charged by a guess (§9.7): what it cost is URnetwork's,
		// and the account's next balance shows it
		if broker.release(ctx, op, true) != nil {
			return errComputeTeePending
		}
		self.log.Warningf("[compute] a TEE call whose usage never became known was given up at no charge: %s", opKey)
		return nil
	}
	return err
}

// The release of a call that expired before it was sent. The broker that admitted it may have ended, or got no answer from
// the account's store, before the account held anything. Then only the customer's hold goes back: a release that waits
// for an account reservation nobody made never ends. A reservation still on its way counts as none only settle after
// the grant's end, which is longer than an admission takes.
func (self *computeTeeBroker) unsent(ctx context.Context, op computeTeeOperation, settle time.Duration) (computeTeeOutcome, error) {
	history, ok := self.account.store.(computeTeeAccountHistory)
	if !ok {
		return computeTeeOutcome{}, errComputeTeePending
	}
	_, err := history.disposition(ctx, op.grant.pick.terms.account, op.opKey)
	switch {
	case err == nil:
		return computeTeeOutcome{release: true, accountHeld: true}, nil
	case errors.Is(err, errComputeUsdcRequestNotReserved) && !self.now().Before(op.grant.expires.Add(settle)):
		return computeTeeOutcome{release: true}, nil
	}
	return computeTeeOutcome{}, errComputeTeePending
}

// Run before the ordinary compute_op_recover pass. A failed lookup leaves its operation
// visible and does not prevent another operation from completing. Only an installed process
// with the shared primary, ledger and account bindings may run this job.
func (self *ComputeEngine) RecoverTeeCharges(ctx context.Context) error {
	install := self.deps.Tee
	if install == nil || install.Authority == nil || self.deps.Env == nil {
		return errComputeTeePending
	}
	db, err := self.deps.Env.Db()
	if err != nil {
		return err
	}
	now := self.clock.Now()
	settings := newComputeTeeOperations(self, db, install).settings
	var after sidecar.Id
	var pending error
	for {
		keys, err := model.ComputeTeePending(ctx, db, now.Add(-settings.TeeRecoverAfter), after, settings.RecoverBatchRowCount)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if err := self.RecoverTeeCharge(ctx, key); err != nil {
				pending = errComputeTeePending
			}
			after = key
		}
		if len(keys) < settings.RecoverBatchRowCount {
			break
		}
	}
	bounds := self.teeBrokerSettings()
	return errors.Join(pending, model.ComputeTeePrune(ctx, db, now.Add(-bounds.UnusedGrantRetention), now.Add(-bounds.ReceiptRetention)))
}
