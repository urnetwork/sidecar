//go:build !sidecar_http && !ios_extension

// The mail component's word to an app's lists on a device enrolled a moment ago (mail_seat.go), once its keys are here.
package sidecar

import "context"

// Raises the hint of the lists on screen (ImapHints) once this device has what a list of the member's mail reads: the
// component's binding and both keys. A list read before was refused, and the message that would raise the hint next may
// be written by another device's ingest, so an app would show the refusal until its own clock has it look again. A
// device that has all of it as the generation starts raises none. stop ends the wait and joins it.
func (self *MailClient) startSeatHint(run *mailComponentRun) (stop func()) {
	ctx, cancel := context.WithCancel(run.ctx)
	// one item of the app's work, so a paused app looks as it runs again
	look := func() (missing bool, taken <-chan struct{}, err error) {
		if self.sidecar != nil {
			release, err := self.sidecar.awaitWorkItem(ctx)
			if err != nil {
				return false, nil, err
			}
			defer release()
		}
		missing, taken = self.seatMissing(ctx, mailSeatMailbox)
		return missing, taken, ctx.Err()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for waited := false; ; waited = true {
			// each armed before the look, as awaitSeat's
			changed := func() chan struct{} {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return self.changed
			}()
			configMoved := self.configMoved()
			missing, taken, err := look()
			if err != nil {
				return
			}
			if !missing {
				if waited {
					self.imapHints.Update(func(revision uint64) uint64 { return revision + 1 })
				}
				return
			}
			select {
			case <-changed:
			case <-configMoved:
			case <-taken:
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
