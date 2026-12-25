//go:build !ios_extension

// This device's clock against api's, from the Dates of the answers its Sidecar already got (DESIGN-MCP.md §51.27;
// START-6): no request is made for it, and the measure stays on the device. An app reads its one Sidecar's
// (Sidecar.DeviceClockSkew) and ur daemon the newest among the networks it hosts (daemon_device_clock.go), so each says
// that the clock is wrong, in the words of device_clock.go, where it would say that the platform can't be reached or
// send a write again and again.
//
// Two readings are taken of the newest answer: the clocks' distance when it arrived, and their distance now, the answer
// aged by this process's elapsed time. The nearer to zero is the measure. A clock a person set right since the answer
// reads right at once, and a computer that slept, whose elapsed time stood still meanwhile, is not taken for one whose
// clock jumped ahead. A clock set wrong since the answer shows with the next one.

package sidecar

import (
	"time"
)

// The skew of this device's clock against api's: unknown before api answered this Sidecar with a Date, as one that
// never enrolled.
func (self *Sidecar) DeviceClockSkew() DeviceClockSkew {
	if self.sidecarApi == nil {
		return DeviceClockSkew{}
	}
	return deviceClockSkewOfApis([]*SidecarApi{self.sidecarApi}, self.settings.LocalSettings.ClockSkewThreshold)
}

// The skew by the newest answer among apis, a nil one skipped: unknown where none answered.
func deviceClockSkewOfApis(apis []*SidecarApi, threshold time.Duration) DeviceClockSkew {
	var newest *SidecarApi
	var date, receivedAt time.Time
	for _, api := range apis {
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
