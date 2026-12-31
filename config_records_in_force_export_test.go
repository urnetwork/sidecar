//go:build !sidecar_http && !ios_extension

// A writer as another build's might be, for the external tests of what readers do with the heads it pushes.

package sidecar

import "github.com/urnetwork/sidecar/protocol/bridge"

// Has this writer ask no record's signer from its next plan on: it pushes and carries records readers refuse, and signs
// the bases over them.
func (self *ConfigWriter) AskNoRecordSignerForTest() {
	self.recordsRefused = func(state *ConfigState, head *ConfigHead) ([]*configRefusedRecord, error) {
		return nil, nil
	}
	self.ownBaseCheck = func(log *ConfigLog, state *ConfigState, header *bridge.ProjectionHeader, plan *configWriterPlan) error {
		return nil
	}
}
