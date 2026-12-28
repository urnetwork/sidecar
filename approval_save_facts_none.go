//go:build ios_extension || sidecar_http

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
