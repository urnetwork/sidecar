//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The end of a cloud computer's public names as its internet access is turned off (tls_publish_container.go): the ones
// from an app, the terminal's, and those whose request still waits.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// How often the enclave's internet access is looked at while names are held.
const tlsNamesInternetWait = 5 * time.Second

// Ends every name while the enclave has no internet access, until ctx ends. An access that isn't known ends none and
// opens none.
func (self *tlsNames) endWithoutInternet(ctx context.Context) {
	for {
		if errors.Is(self.publisher.container.allowed(), ErrTlsPublishNoInternet) {
			self.endAll(ctx, TlsNameEndNoInternet)
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(tlsNamesInternetWait):
		}
	}
}

// Ends every name for end, and waits for none.
func (self *tlsNames) endAll(ctx context.Context, end string) {
	given := map[string]bool{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, held := range self.held {
			given[tlsNameOf(held.settings.Host)] = true
			held.stop(end)
		}
	}()
	for name, publish := range self.publisher.lives() {
		if given[name] {
			continue
		}
		// one that `ur bridge public-tls` opened
		if err := self.publisher.unpublish(ctx, publish.host, publish.port, SidecarActUnconfirmed); err != nil && !errors.Is(err, ErrTlsPublishAbsent) {
			self.logf("[tls]a public name was not ended with the internet access: %s", err)
		}
	}
}
