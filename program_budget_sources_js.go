//go:build js && !ios_extension && !sidecar_http

// The page leg has no device budget view (harness_turn_meter_budget_js.go): the compute broker's spend view and the
// budget ledger are the native legs'. So ur.io's program list names spend not_built, and a run or an import sheet
// reads no ceilings, which refuses an agent that asks a budget of its own (ProgramRunSources.Ceilings) and drops an
// imported agent's budget (ProgramImport.capBudget), rather than reading a cap it cannot see.

package sidecar

import (
	"context"
)

// None on the page leg: the list names spend not_built.
func (self *Sidecar) programListSpend() func(ctx context.Context) (map[Id]ProgramAgentSpend, error) {
	return nil
}

// None on the page leg: a budget of an agent's own is refused at run and dropped at import.
func (self *Sidecar) programCeilingsSource() func(ctx context.Context) (*ProgramRunCeilings, error) {
	return nil
}
