//go:build !ios_extension && sidecar_http

package sidecar

import (
	"time"
)

// See record_approval_away_silence.go. Nothing here goes on offline.
func (self *Sidecar) storeSilent() (limit time.Duration, lasts bool) {
	return 0, false
}
