//go:build sidecar_http && !ios_extension

package sidecar

// No page runs on this leg, so nobody is shown what a key says yes to (harness_save_facts.go).
func (self *ApprovalRender) keyedFacts() []*ApprovalLine {
	return nil
}
