// The hosting service can attach its account key to a ledger operation. The
// ledger and the key's usage always change on the same transaction.

package model

import (
	"context"
	"errors"
	"sync"

	operator "github.com/urnetwork/operator-core"
)

// This refusal rolls back the open row before any provider starts work.
var ErrComputeAgentBudget = errors.New("the agent key cannot authorize this work")

// Implemented by a host with agent accounts. Work is identified by the
// ledger's operation key, including after a restart or an interval transfer.
type ComputeAgentAccounting interface {
	OpenInTx(ctx context.Context, tx operator.DbTx, op *ComputeOp, clientId operator.Id) error
	FinishInTx(ctx context.Context, tx operator.DbTx, op *ComputeOp) error
	TransferInTx(ctx context.Context, tx operator.DbTx, source *ComputeOp, destination *ComputeOp) error
	EnclaveInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id, enclaveId operator.Id, sidecarId operator.Id, previous operator.Id) error
}

var (
	computeAgentAccountingLock sync.Mutex
	computeAgentAccounting     ComputeAgentAccounting
)

// Install the host's accounting once at startup.
func RegisterComputeAgentAccounting(accounts ComputeAgentAccounting) {
	computeAgentAccountingLock.Lock()
	defer computeAgentAccountingLock.Unlock()
	if accounts == nil || computeAgentAccounting != nil {
		panic("compute agent accounting requires one host")
	}
	computeAgentAccounting = accounts
}

// Standalone ledgers have no agent accounts.
func ComputeAgentAccounts() ComputeAgentAccounting {
	computeAgentAccountingLock.Lock()
	defer computeAgentAccountingLock.Unlock()
	return computeAgentAccounting
}

// Identifies the authenticated client in a paid request.
type computeAgentClientKey struct{}

// Only the authenticated handler sets this value. It identifies a client,
// never a key named by the request body.
func WithComputeAgentClient(ctx context.Context, id operator.Id) context.Context {
	return context.WithValue(ctx, computeAgentClientKey{}, id)
}

// Notify the host only for paid work. Identity, search contents and prompts
// are not part of a usage counter.
func computeAgentOpenInTx(ctx context.Context, tx operator.DbTx, op *ComputeOp) error {
	if op.State == ComputeOpStateVoid {
		return nil
	}
	switch op.Kind {
	case ComputeChargeKindInference, ComputeChargeKindWebSearch, ComputeChargeKindEnclaveRun, ComputeChargeKindEnclaveDisk, ComputeChargeKindEnclaveHostEgress:
	default:
		return nil
	}
	accounts := ComputeAgentAccounts()
	if accounts == nil {
		return nil
	}
	clientId, _ := ctx.Value(computeAgentClientKey{}).(operator.Id)
	if err := accounts.OpenInTx(ctx, tx, op, clientId); err != nil {
		return err
	}
	if op.State == ComputeOpStateSettled {
		return accounts.FinishInTx(ctx, tx, op)
	}
	return nil
}

// Settlement and void race on the operation row. Only the winner moves the
// corresponding reservation.
func computeAgentFinishInTx(ctx context.Context, tx operator.DbTx, op *ComputeOp) error {
	if accounts := ComputeAgentAccounts(); accounts != nil {
		return accounts.FinishInTx(ctx, tx, op)
	}
	return nil
}
