//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Gives the mail made with these settings its own clock, so a case can pass the hours between a list's requests without
// moving the device's, whose tokens and signed writes the servers hold to theirs. Set it before the mail is made.
func (self *MailSettings) SetClockForTest(clock Clock) {
	self.clock = clock
}
