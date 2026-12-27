//go:build !sidecar_http && !ios_extension

// A writer as another build's might be, for the external tests of what readers do with the heads it pushes.

package sidecar

// Has this writer ask no record's signer from its next plan on: it pushes and carries records readers refuse.
func (self *ConfigWriter) AskNoRecordSignerForTest() {
	self.recordsRefused = func(state *ConfigState, head *ConfigHead) ([]*configRefusedRecord, error) {
		return nil, nil
	}
}
