//go:build ios_extension || sidecar_http

package sidecar

// The network's policy isn't read on these legs, and nobody is shown an act here.
func (self *Sidecar) signedActFacts(statements []*sidecarActStatement) []*ApprovalLine {
	return nil
}

// No lines: this build shows nobody a sheet.
func (self *sidecarAct) facts() []*ApprovalLine {
	return nil
}

// No sheet of a browser asks here, so none leaves a loss out.
func (self *sidecarAct) saysLosses() bool {
	return true
}

// No page runs on them either.
func (self *Sidecar) asksInBrowser() bool {
	return false
}

// These builds don't read what the statements do to files.
func (self *Sidecar) saysFilesLost(statements []*sidecarActStatement) bool {
	return false
}
