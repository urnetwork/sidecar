//go:build !ios_extension

package sidecar

// Whether ending this process now stops a mail to somebody outside the network that this device itself still has to hand
// over, one that is put off included: it then waits until the process runs again. An app says so before it quits (owner
// decision 1319). False where a server or another device sends it, and on a leg that sends no mail. From memory: it
// reads no store and asks nobody.
func (self *Sidecar) EndingStopsMail() bool {
	client, ok := self.mail.Load().(interface{ sendingHere() bool })
	return ok && client.sendingHere()
}
