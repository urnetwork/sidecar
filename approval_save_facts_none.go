//go:build ios_extension || sidecar_http

// What a browser's sheet says of an act (harness_save_facts.go), on the two legs that sign acts or read them and show nobody a sheet.
// They link nothing of the Harness (DESIGN-COMPUTE §15.4), so what identity_act.go asks for is answered here with nothing.

package sidecar

// The network's policy isn't read on these legs, and nobody is shown an act here.
func (self *Sidecar) signedActFacts(statements []*sidecarActStatement) []*ApprovalLine {
	return nil
}

// No lines: nobody is shown an act on these legs.
func (self *sidecarAct) facts() []*ApprovalLine {
	return nil
}

// Always true: without the network's policy an act is taken to be one that may lose something.
func (self *sidecarAct) saysLosses() bool {
	return true
}

// No page runs on them either.
func (self *Sidecar) asksInBrowser() bool {
	return false
}

// Always false on these legs, which read no policy that could tell.
func (self *Sidecar) saysFilesLost(statements []*sidecarActStatement) bool {
	return false
}
