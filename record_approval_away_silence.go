//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"time"
)

// Whether the store lately gave no answer (storeSilence), and how long a step then waits for one.
func (self *Sidecar) storeSilent() (limit time.Duration, lasts bool) {
	models, err := self.models()
	if err != nil || !models.silence.lasts(self.clock.Now()) {
		return 0, false
	}
	return self.settings.Harness.SessionClaimOfflineAfter, true
}
