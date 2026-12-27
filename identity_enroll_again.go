//go:build !ios_extension

// A first enrollment's mint and its bind, each asked again while api does not answer it (§7.8).
//
// The mint spends one of the auth key's uses, and most keys have one: a code scanned from a screen, a cloud VM's first
// boot. A connection that dropped at either request therefore left the key spent and the device out, with nothing to
// try again with. Both are safe to ask again as they were sent. api answers a mint that names the same key and the same
// ClientKey with the client the first one made, and a bind of the same signed bytes with the generation it holds.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// The asks of one enrollment, both of them within one bound.
type enrollmentAsks struct {
	sidecar  *Sidecar
	settings *SidecarBundleSettings
	// when the last try of either may start
	endTime time.Time
}

// One enrollment's asks, their bound counted from now.
func (self *Sidecar) newEnrollmentAsks() *enrollmentAsks {
	settings := self.bundleSettings()
	return &enrollmentAsks{sidecar: self, settings: settings, endTime: self.clock.Now().Add(settings.AskTimeout)}
}

// Asks, and asks again at growing intervals while unanswered says that api did not answer, until the asks' bound, or
// the caller or the Sidecar is gone. Any answer, a refusal too, is passed on, and the last try's error past the bound.
func askEnrollment[T any](ctx context.Context, asks *enrollmentAsks, unanswered func(err error) bool, ask func() (T, error)) (T, error) {
	for wait := asks.settings.RetryInterval; ; wait = min(2*wait, asks.settings.RetryMaxInterval) {
		result, err := ask()
		if err == nil || !unanswered(err) || asks.endTime.Before(asks.sidecar.clock.Now().Add(wait)) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, err
		case <-asks.sidecar.ctx.Done():
			return result, err
		case <-asks.sidecar.clock.After(wait):
		}
		if ctx.Err() != nil {
			return result, err
		}
	}
}

// Whether err may hide a mint that api made: no reply or a 5xx. A limiter's 429 made none, and its wait is the caller's.
func enrollmentMintUnanswered(err error) bool {
	apiErr := &SidecarApiError{}
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusTooManyRequests {
		return false
	}
	return bundleReadUnanswered(err)
}
