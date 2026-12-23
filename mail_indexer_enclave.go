//go:build !sidecar_http && !ios_extension

package sidecar

import "slices"

// The incarnations of the network's indexer enclave that receive its mail now, none before a Team's notice has run
// (EnclaveIndexerServingGate); both of them while one hands over to the other. Their designation names the enclave and
// no device, so MailDesignatedReceivers, which reads the designations of devices, lists none of them.
func (self *MailClient) enclaveReceivers(state *ConfigState, services MailIndexerServices) []Id {
	if state == nil {
		return nil
	}
	now, delay := self.clock.Now().UnixMilli(), self.enclaveSettings().IndexerTeamReceptionDelay
	indexer, ok := state.EnclaveIndexer(now, delay, nil)
	if !ok || !indexer.Receiving {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(indexer.Incarnations), func(sidecarId Id) bool {
		_, designated := enclaveMailDesignation(state, sidecarId, services, now, delay)
		return !designated
	})
}
