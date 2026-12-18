//go:build js && !ios_extension && !sidecar_http

// Browser clients defer mail blocking work to the receiving devices.
package sidecar

import "time"

// A browser has neither a receiver nor the native fetch sessions.
func (self *MailClient) watchMailBlocks(run *mailComponentRun) func() { return func() {} }

// Browser builds leave receiver work to native owner devices.
func (self *MailClient) passMailBlocks(run *mailComponentRun) time.Duration { return 0 }
