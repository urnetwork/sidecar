//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Whose budget an import's model calls spend (DESIGN-COMPUTE §43.7, QD-2211). An import's enclave runs that import and
// nothing else, and the device that got it reserved one billing agent for it, which outlives the enclave across updates.
// Its machine's time is charged to the enclave and its model calls to that agent, so the import's page adds both.
package sidecar

import "errors"

// This enclave already charges its calls to another import's agent.
var ErrProgramImportBilling = errors.New("this enclave's calls are already another import's")

// Has every model call of this enclave name agentId as the agent whose budget it spends, whichever of its agents makes
// it: the enclave's daemon binds it once the device that got the import has said it, before the import's first turn.
// It gives the enclave nothing: a call is still held to the enclave's own cap and its sponsor's. An enclave holds one
// import, so a second agent is refused, and the same one again changes nothing. Only an agents' enclave binds one.
func (self *Sidecar) BindImportBilling(agentId Id) error {
	if agentId == (Id{}) || self.enclaveInferenceSponsor() == nil {
		return ErrProgramImportChanged
	}
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return err
	}
	return infer.router.bindImportBilling(agentId)
}

// See Sidecar.BindImportBilling.
func (self *inferRouter) bindImportBilling(agentId Id) error {
	if !self.importBillingAgentId.CompareAndSwap(nil, &agentId) && *self.importBillingAgentId.Load() != agentId {
		return ErrProgramImportBilling
	}
	return nil
}
