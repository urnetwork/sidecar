//go:build !sidecar_http

// Bridges for MAIL-M7-07's external tests: how many queries wait for a slot, so a test knows every one has asked before
// it frees a slot, and the error that a lookup answers with.

package sidecar

// The error of a lookup, on every platform.
type MailDnsErrorForTest = mailDnsError

// The queries budget holds waiting for a slot.
func MailAuthBudgetWaitingForTest(budget *MailAuthBudget) int {
	budget.stateLock.Lock()
	defer budget.stateLock.Unlock()
	return len(budget.waiters)
}
