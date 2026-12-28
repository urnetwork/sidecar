//go:build !ios_extension

// A device clock off the platform's, named as the cause (DESIGN-MCP.md §51.27, "Server time for contract deadlines";
// CO-174, "Server-clock offset + tell the user"; D-AG-36, R-AG-29): a VM whose clock ran 8 hours fast got no contracts,
// and the person read "Can't reach URnetwork". The SDK and connect judge every contract deadline on the platform's
// time, an offset measured from the platform's answers to the device's own requests (connect platform_clock.go's
// PlatformClock, sdk device_clock.go); this file is what sidecar says of it:
//
//	source    the device's one measure, from the answers of api it already got (sidecar_clock.go): an app reads its own
//	          Sidecar's, and ur daemon installs its hosted networks' (SetDeviceClockSkewSource); none installed reads as
//	          a right clock, so nothing is ever said on a guess
//	wrong     the measure's own verdict: off by more than its threshold (5 minutes, connect's SkewThreshold) beyond its
//	          uncertainty
//	words     the apps' own approved strings, urnetwork/localizations' device_clock_ahead or device_clock_behind with the
//	          duration in words to the minute, and on Linux and Windows device_clock_fix_dual_boot after it; `ur status`
//	          prints them, and an MCP answer that would say the platform can't be reached names clock_skew with them
//	          (mcp/clock_skew.go)
//
// Nothing here sets the device's clock, and the offset stays on the device: nothing new reaches the server (§51.16).
// Safe for concurrent use.

package sidecar

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// How far the device clock is off the platform's, as last measured (connect's PlatformClockSkew, carried as is).
type DeviceClockSkew struct {
	// Whether any sample has been taken. False reads as a right clock.
	Known bool `json:"known"`
	// The device clock minus the platform's, in milliseconds: positive when the device is ahead.
	DeviceAheadMillis int64 `json:"device_ahead_ms"`
	// Half the width of the interval the offset is known to lie in.
	UncertaintyMillis int64 `json:"uncertainty_ms"`
	// Off by more than the threshold beyond the uncertainty: the person should set it right.
	Wrong bool `json:"wrong"`
}

// The device's one measure of its clock's skew: connect's PlatformClock, where the daemon's connect measures one.
type DeviceClockSkewSource interface {
	DeviceClockSkew() DeviceClockSkew
}

// Holds the source of the clock's skew, the installed measure, so that it can be swapped at once.
type deviceClockSkewSourceHolder struct {
	source DeviceClockSkewSource
}

var deviceClockSkewSource atomic.Pointer[deviceClockSkewSourceHolder]

// Installs the device's measure; nil removes it.
func SetDeviceClockSkewSource(source DeviceClockSkewSource) {
	if source == nil {
		deviceClockSkewSource.Store(nil)
		return
	}
	deviceClockSkewSource.Store(&deviceClockSkewSourceHolder{source: source})
}

// The device clock's skew now: unknown, a right clock, where no measure is installed.
func CurrentDeviceClockSkew() DeviceClockSkew {
	holder := deviceClockSkewSource.Load()
	if holder == nil {
		return DeviceClockSkew{}
	}
	return holder.source.DeviceClockSkew()
}

// urnetwork/localizations' approved English texts (owner 2026-12-18: "Approve as written"), the key's en, with
// {duration} where the duration goes. device_clock_test.go holds them to the store where it is checked out beside.
const (
	DeviceClockAheadText     = "This device's clock is {duration} ahead. Turn on setting the date and time automatically, then connect again."
	DeviceClockBehindText    = "This device's clock is {duration} behind. Turn on setting the date and time automatically, then connect again."
	DeviceClockDualBootText  = "If this computer also runs another operating system, or this is a virtual machine, they may disagree about the time zone of the hardware clock: set both to keep it in UTC."
	deviceClockDurationField = "{duration}"
)

// A skew's size in words, rounded to the minute, as the store's description asks: "8 hours", "1 hour 12 minutes",
// "5 minutes".
func DeviceClockDurationWords(millis int64) string {
	if millis < 0 {
		millis = -millis
	}
	minutes := (time.Duration(millis)*time.Millisecond + 30*time.Second) / time.Minute
	hours, minutes := minutes/60, minutes%60
	unit := func(count time.Duration, one string) string {
		if count == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", count, one)
	}
	switch {
	case hours == 0:
		return unit(minutes, "minute")
	case minutes == 0:
		return unit(hours, "hour")
	}
	return unit(hours, "hour") + " " + unit(minutes, "minute")
}

// urnetwork/localizations' keys of the ahead and the behind text, by which an app reads them in the person's language.
const (
	DeviceClockAheadTextKey  = "device_clock_ahead"
	DeviceClockBehindTextKey = "device_clock_behind"
)

// The key of the text that tells the person of skew, "" for a clock not known to be wrong.
func DeviceClockTextKey(skew DeviceClockSkew) string {
	switch {
	case !skew.Known || !skew.Wrong || skew.DeviceAheadMillis == 0:
		return ""
	case skew.DeviceAheadMillis < 0:
		return DeviceClockBehindTextKey
	}
	return DeviceClockAheadTextKey
}

// What to tell the person of skew on goos, in the store's order: nothing for a clock not known to be wrong; else the
// ahead or behind text with the duration, then on Linux and Windows the dual-boot fix.
func DeviceClockMessages(skew DeviceClockSkew, goos string) []string {
	if !skew.Known || !skew.Wrong || skew.DeviceAheadMillis == 0 {
		return nil
	}
	text := DeviceClockAheadText
	if skew.DeviceAheadMillis < 0 {
		text = DeviceClockBehindText
	}
	messages := []string{strings.Replace(text, deviceClockDurationField, DeviceClockDurationWords(skew.DeviceAheadMillis), 1)}
	if goos == "linux" || goos == "windows" {
		messages = append(messages, DeviceClockDualBootText)
	}
	return messages
}
