//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import "time"

// Tells a device's mail when a same-network message came by the clock its Harness runs on in a test
// (HarnessSettings.SetClockForTest), so a program's item is due by one clock while the push itself keeps the servers'
// time. Set it before the Sidecar's mail is made.
func (self *MailIngestSettings) SetPushTimeForTest(pushTime func(time.Time) time.Time) {
	self.pushTime = pushTime
}
