//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's own measure of the device clock (DESIGN-MCP.md §51.27; START-6): how far this computer's clock is off
// api's, from the Dates of the answers its hosted networks already got, with no request made for it. ur daemon installs
// it as the device's DeviceClockSkewSource (device_clock.go), so `ur status` and an MCP answer name a wrong clock with
// the words the apps use, instead of a platform that can't be reached.
//
// Two readings are taken of the newest answer: the clocks' distance when it arrived, and their distance now, the answer
// aged by this process's elapsed time. The nearer to zero is the measure. A clock a person set right since the answer
// reads right at once, and a computer that slept, whose elapsed time stood still meanwhile, is not taken for one whose
// clock jumped ahead. A clock set wrong since the answer shows with the next one.

package sidecar

import (
	"time"
)

// The skew of this device's clock against api's: unknown before any hosted network's api answered with a Date.
func (self *Daemon) DeviceClockSkew() DeviceClockSkew {
	var newest *SidecarApi
	var date, receivedAt time.Time
	for _, network := range self.Sidecars() {
		api := network.Sidecar.sidecarApi
		if api == nil {
			continue
		}
		if observed, received := api.lastApiTime(); receivedAt.Before(received) {
			newest, date, receivedAt = api, observed, received
		}
	}
	if newest == nil {
		return DeviceClockSkew{}
	}
	now := newest.now()
	return deviceClockSkewOf(&deviceClockAnswer{
		date:       date,
		receivedAt: receivedAt.Round(0),
		now:        now.Round(0),
		elapsed:    now.Sub(receivedAt),
		// api read its clock inside the round trip and wrote whole seconds, so the Date is at most this much old
		uncertainty: newest.settings.ApiClockMaxRoundTrip + time.Second,
	}, self.settings.Local.ClockSkewThreshold)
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
