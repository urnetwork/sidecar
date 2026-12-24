//go:build !ios_extension && !sidecar_http

// An import's machine and gateway draw on one enrolled subject (IMP-22).
// This reader adds no ledger entries or independent charging authority.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"math"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A complete month for the exclusive billing agent. The host authenticates
// enrollment, the current installation and its entire replacement history,
// both usage sources and outstanding reservations. Only settled applicable
// kind 21 decisions, in order, may appear here. An incomplete or shared
// subject is an error. The process agent is never a fallback.
type ProgramImportMeter interface {
	ImportCharges(ctx context.Context, enclave Id, snapshot ProgramSha256) (*ProgramImportCharges, error)
}

// Running and model charges cover every incarnation up to this read.
// A missing figure is different from a verified zero.
type ProgramImportCharges struct {
	MemberId       Id
	ProgramId      Id
	BillingAgentId Id
	EnclaveId      Id
	Snapshot       ProgramSha256
	Period         string
	RunningNanoUsd *uint64
	ModelNanoUsd   *uint64
	HeldNanoUsd    uint64
	Raises         []*protocol.BudgetFields
	Community      bool
	MayRaise       bool
	// A tighter ordinary policy can still exclude a new paid action.
	limited bool
}

// The T57 view is informational. A new limit still requires the ordinary
// kind 21 approval, and a complete fresh read before another paid action.
type ProgramImportBudget struct {
	Period         string `json:"period"`
	LimitNanoUsd   uint64 `json:"limit_nano_usd"`
	SpentNanoUsd   uint64 `json:"spent_nano_usd"`
	BillingAgentId string `json:"-"`
}

var ErrProgramImportBudget = errors.New("this import has reached its monthly budget")

// A stopped import may show an approved increase. Never infer a raise
// from the broker's balance, or count an existing hold as settled spend.
func (self *ProgramImportCharges) budget(now time.Time, enclave Id, snapshot ProgramSha256, approved uint64) (*ProgramImportBudget, error) {
	if self == nil || self.MemberId == (Id{}) || self.ProgramId == (Id{}) || self.BillingAgentId == (Id{}) ||
		enclave == (Id{}) || snapshot == (ProgramSha256{}) || self.EnclaveId != enclave || self.Snapshot != snapshot ||
		self.Period != now.UTC().Format("2006-01") || approved == 0 || approved > math.MaxInt64 ||
		self.RunningNanoUsd == nil || self.ModelNanoUsd == nil || *self.ModelNanoUsd > math.MaxUint64-*self.RunningNanoUsd {
		return nil, ErrProgramImportChanged
	}
	result := &ProgramImportBudget{
		Period: self.Period, LimitNanoUsd: approved,
		SpentNanoUsd: *self.RunningNanoUsd + *self.ModelNanoUsd,
	}
	for _, raise := range self.Raises {
		if self.Community || raise == nil || raise.Period != 2 || !bytes.Equal(raise.AgentId, self.BillingAgentId.Bytes()) ||
			raise.Current != result.LimitNanoUsd || raise.Amount <= raise.Current || raise.Amount > math.MaxInt64 {
			return nil, ErrProgramImportChanged
		}
		result.LimitNanoUsd = raise.Amount
	}
	if result.SpentNanoUsd >= result.LimitNanoUsd && self.MayRaise && !self.Community {
		result.BillingAgentId = self.BillingAgentId.String()
	}
	return result, nil
}

// The remaining room must cover existing holds before another call.
func (self *ProgramImportCharges) admits(budget *ProgramImportBudget) bool {
	return !self.limited && budget.SpentNanoUsd < budget.LimitNanoUsd &&
		self.HeldNanoUsd < budget.LimitNanoUsd-budget.SpentNanoUsd
}

// Refuses a message to an import whose month does not pay for a turn, as importBudget read it with err. Only charges that
// came to the budget stop its machine too, since a stop keeps nothing of its container but the snapshot of the Get. A
// month that could not be read, what a call under way holds and another cap of the device start no turn and stop nothing.
func (self *ProgramImportCharges) admitMessage(budget *ProgramImportBudget, err error, stop func() error) error {
	switch {
	case err != nil:
		return err
	case budget.reached():
		return errors.Join(ErrProgramImportBudget, stop())
	case !self.admits(budget):
		return ErrProgramImportBudget
	}
	return nil
}

// Whether the month's charges came to the limit. What a call under way holds is not charged yet, so it stops nothing.
func (self *ProgramImportBudget) reached() bool {
	return self.LimitNanoUsd <= self.SpentNanoUsd
}

// Replacements may change the incarnation or enclave, never the bill's
// identity. Scope a session to the first authenticated read of its install.
type programImportSubject struct {
	member  Id
	program Id
	agent   Id
}

// Check both charged amounts and held work against the same billing agent.
func (self *ProgramImportSession) checkBudget(ctx context.Context) error {
	charges, err := self.runtime.ImportCharges(ctx, self.id, self.snapshot)
	if err != nil {
		return err
	}
	balance, err := charges.budget(self.clock.Now(), self.id, self.snapshot, self.approved)
	if err != nil {
		return err
	}
	subject := programImportSubject{member: charges.MemberId, program: charges.ProgramId, agent: charges.BillingAgentId}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.subject != (programImportSubject{}) && self.subject != subject {
		return ErrProgramImportChanged
	}
	self.subject = subject
	if !charges.admits(balance) {
		return ErrProgramImportBudget
	}
	return ctx.Err()
}

// Each charge update and paid operation must pass this check in addition
// to ordinary limits. Stop the exact admitted incarnation on exhaustion or
// lost evidence. A concurrent wake owns its own before and after checks.
func (self *ProgramImportSession) CheckBudget(ctx context.Context) error {
	self.stateLock.Lock()
	if self.phase != "running" && self.phase != "ready" {
		self.stateLock.Unlock()
		return ErrProgramImportUnavailable
	}
	generation := self.generation
	self.stateLock.Unlock()
	err := self.checkBudget(ctx)
	self.stateLock.Lock()
	if self.generation != generation || self.phase != "running" && self.phase != "ready" {
		self.stateLock.Unlock()
		return ErrProgramImportChanged
	}
	if err == nil {
		self.stateLock.Unlock()
		return nil
	}
	self.phase = "stopping"
	self.stateLock.Unlock()
	return self.stopForBudget(ctx, err)
}

// Stop also on uncertainty. Never admit another wake after a lost response.
func (self *ProgramImportSession) stopForBudget(ctx context.Context, err error) error {
	stopErr := self.runtime.Stop(context.WithoutCancel(ctx), self.id)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stopErr != nil {
		self.phase = "failed"
		return errors.Join(err, stopErr)
	}
	self.phase = "stopped"
	return err
}
