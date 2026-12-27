//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import (
	"time"
)

// Gives the mail made with these settings its own clock, so a case can pass the hours between a list's requests without
// moving the device's, whose tokens and signed writes the servers hold to theirs. Set it before the mail is made.
func (self *MailSettings) SetClockForTest(clock Clock) {
	self.clock = clock
}

// Gives the mail made with these settings its own reading of our server's time (MailBinding.ServerTime), so a case can
// pass the days a message stands in Trash without moving the time that the device's tokens and signed writes go by. Set it
// before the mail is made.
func (self *MailSettings) SetServerTimeForTest(serverTime func() (time.Time, bool)) {
	self.serverTime = serverTime
}
