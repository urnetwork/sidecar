//go:build !ios_extension

// This device's clock against api's, from the Date of an answer a network already got (START-6; DESIGN-MCP.md R-AG-29):
// what `ur daemon` measures for its computer (daemon_device_clock.go) and an app for its phone (Sidecar.DeviceClockSkew,
// which the sdk's Sidecar.ClockSkew answers), so a clock hours off is named, and a refused write is not all a person
// sees. No request is made for it.
//
// Two readings are taken of the newest answer: the clocks' distance when it arrived, and their distance now, the answer
// aged by this process's elapsed time. The nearer to zero is the measure. A clock a person set right since the answer
// reads right at once, and a computer that slept, whose elapsed time stood still meanwhile, is not taken for one whose
// clock jumped ahead. A clock set wrong since the answer shows with the next one.

package sidecar

import (
	"time"
)

// The skew of this device's clock against the network's api: unknown before api answered with a Date, as on a device that
// never reached it, and after a page's fetch, which hides the Date.
func (self *Sidecar) DeviceClockSkew() DeviceClockSkew {
	return self.sidecarApi.deviceClockSkew(self.settings.LocalSettings.ClockSkewThreshold)
}

// The measure of the newest answer, unknown for none; a nil api answered none.
func (self *SidecarApi) deviceClockSkew(threshold time.Duration) DeviceClockSkew {
	if self == nil {
		return DeviceClockSkew{}
	}
	date, receivedAt := self.lastApiTime()
	if receivedAt.IsZero() {
		return DeviceClockSkew{}
	}
	now := self.now()
	return deviceClockSkewOf(&deviceClockAnswer{
		date:       date,
		receivedAt: receivedAt.Round(0),
		now:        now.Round(0),
		elapsed:    now.Sub(receivedAt),
		// api read its clock inside the round trip and wrote whole seconds, so the Date is at most this much old
		uncertainty: self.settings.ApiClockMaxRoundTrip + time.Second,
	}, threshold)
}

// One answer of api's as the device's clock and its elapsed time saw it.
type deviceClockAnswer struct {
	// The answer's Date.
	date time.Time
	// The device's wall clock when it arrived, and now.
	receivedAt time.Time
	now        time.Time
	// The time this process counted between the two, whatever the wall clock was set to meanwhile.
	elapsed time.Duration
	// How far the Date may be from api's clock at the receipt.
	uncertainty time.Duration
}

// The measure of one answer: the smaller of the distances at its receipt and now, and none where the clock crossed
// api's in between, which only setting it does.
func deviceClockSkewOf(answer *deviceClockAnswer, threshold time.Duration) DeviceClockSkew {
	atReceipt := answer.receivedAt.Sub(answer.date)
	ahead := answer.now.Sub(answer.date.Add(answer.elapsed))
	if (0 < atReceipt) != (0 < ahead) {
		ahead = 0
	} else if atReceipt.Abs() < ahead.Abs() {
		ahead = atReceipt
	}
	return DeviceClockSkew{
		Known:             true,
		DeviceAheadMillis: ahead.Milliseconds(),
		UncertaintyMillis: answer.uncertainty.Milliseconds(),
		Wrong:             0 < threshold && threshold+answer.uncertainty < ahead.Abs(),
	}
}
