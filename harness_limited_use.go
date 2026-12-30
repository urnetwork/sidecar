//go:build !ios_extension && !sidecar_http

// How the Harness asks for a person's yes to their own key's use on what a Google calendar gave (limited_use_yes.go):
// once in a session. A no is the session's, for every agent of it, until the person picks the model again or retries.
// It is kept in memory alone: a daemon that starts anew asks anew.

package sidecar

// Whether a run waits for the disclosure of id where nobody watches it: the tiers' page, and a yes for a session, each
// of which the person can give from any of their devices.
func harnessDisclosureWaits(id string) bool {
	return id == ComputeDisclosureIdModelTiers || limitedUseYes(id)
}

// Whether the person said no to id, a yes for a session; false for every other disclosure.
func (self *Harness) limitedUseDeclined(id string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.limitedUseDeclinedIds[id]
}

// Notes the person's no to id.
func (self *Harness) declineLimitedUse(id string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.limitedUseDeclinedIds == nil {
		self.limitedUseDeclinedIds = map[string]bool{}
	}
	self.limitedUseDeclinedIds[id] = true
}

// Forgets the person's no to id, so the next call asks them. Nothing for an id they said no to never.
func (self *Harness) askLimitedUseAgain(id string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.limitedUseDeclinedIds, id)
}
