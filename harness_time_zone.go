//go:build !ios_extension && !sidecar_http

package sidecar

// A network that has a time zone (CO-265), as that of this device's Sidecar.
type harnessZonedNetwork interface {
	timeZone() *TimeZone
}

var _ harnessZonedNetwork = (*harnessSidecarNetwork)(nil)

func (self *harnessSidecarNetwork) timeZone() *TimeZone {
	if self == nil || self.sidecar == nil {
		return nil
	}
	return self.sidecar.TimeZone()
}

// The zone that an agent in network reads and writes times in, nil where the network can't say, which is UTC.
func harnessTimeZoneOf(network any) *TimeZone {
	if zoned, ok := network.(harnessZonedNetwork); ok {
		return zoned.timeZone()
	}
	return nil
}

func (self *Harness) timeZone() *TimeZone {
	return harnessTimeZoneOf(self.network)
}

func (self *HarnessCall) timeZone() *TimeZone {
	if self.run == nil || self.run.harness == nil {
		return nil
	}
	return self.run.harness.timeZone()
}
