//go:build !ios_extension

// The end of an ephemeral sidecar's client (§7.7, §18.8's close; D-SDK-17): api answers an ephemeral mint with a 128-bit
// close capability once, and reaps the client at once when it comes back, where the lease alone takes 30 to 36 minutes.
// Only an enrollment made --ephemeral keeps it, in memory: its keychain is in memory too, so no later start can go on as
// that client. A sidecar whose state is on disk goes on after a restart, and its client stays.

package sidecar

import (
	"context"
	"fmt"
)

// POST /sidecar/close: ends the ephemeral client capability was minted with. Public, so it presents no token, and api
// answers alike whether the capability matched, so it is never learned from the answer.
func (self *SidecarApi) CloseEphemeralClient(ctx context.Context, capability string) error {
	route := "POST /sidecar/close"
	if capability == "" {
		return fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	_, err := self.send(ctx, &sidecarApiRequest{
		route:       route,
		operation:   "close_ephemeral",
		method:      "POST",
		url:         self.settings.ApiUrl + "/sidecar/close",
		body:        []byte(capability),
		contentType: "text/plain",
	})
	return err
}

// Keeps the capability of the client an ephemeral enrollment made, in place of one it replaced.
func (self *Sidecar) keepEphemeralClose(capability string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ephemeralClose = capability
}

// Tells api that an ephemeral sidecar's work is over, which ends its client at once. Its host calls it last, once
// CloseAndWait has ended the generation, so that nothing still polls as the client. Best effort: the lease ends a
// client this never reached. Nothing is sent, and nil answered, for a sidecar that is not ephemeral or was ended before.
func (self *Sidecar) EndEphemeralClient(ctx context.Context) error {
	capability := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		capability := self.ephemeralClose
		self.ephemeralClose = ""
		return capability
	}()
	if capability == "" {
		return nil
	}
	return self.sidecarApi.withByJwt("").CloseEphemeralClient(ctx, capability)
}
