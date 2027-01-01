//go:build !ios_extension && !sidecar_http

// The network's time zone (CO-265): the one zone that a person and a model read and write times in, on every device, in
// every enclave and for a whole Team, wherever the person travels.
//
//	kept      in the config head's ServiceSettings.time_zone, which compiles into no row, so a server has it only as
//	          ciphertext (config_settings.go)
//	first     the device that makes the network puts its own zone into the first head (config_bootstrap.go). A network
//	          without one gets that of the first device of an Owner's that meets it so, unasked, as K_sock's rotation is:
//	          each saves after a random wait, by an edit that leaves the zone that the newest head has. Of two at once one
//	          zone stands, and both devices read that one from the log. UTC is given by none: a server has it that nobody
//	          set, and people find it hard to read
//	changed   by a person's confirmed act on an Owner's or Admin's device (SaveServiceSettings)
//	read      by Sidecar.TimeZone, for a session, a script, a tool and the command line

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/timezone"
)

// A person gave a name that is no zone's.
var ErrTimeZoneUnknown = errors.New("there is no such time zone")

// The zone that times are read and written in.
type TimeZone struct {
	// Never nil.
	Location *time.Location
	// Its name, such as America/Chicago, "" where this device tells only its offset.
	Name string
	// The network's. False for this device's own, which stands in where the network has none or it can't be read here.
	IsNetworks bool
	// When the network got it, the zero time for a device's own.
	Since time.Time
	// The network's zone where this release has no data of it, so that this device's own stands in.
	Unknown string
}

// The zone's name and whose it is, as a sentence has it: "America/Chicago, the network's time zone".
func (self *TimeZone) Text() string {
	switch {
	case self == nil:
		return ""
	case self.IsNetworks:
		return self.Name + ", the network's time zone"
	case self.Name != "":
		return self.Name + ", this device's own time zone"
	}
	return "this device's own time zone"
}

// The zone of this Sidecar's network, else this device's own. An enclave has its network's or UTC, never that of the
// computer it runs on (SidecarSettings.DeviceTimeZone).
func (self *Sidecar) TimeZone() *TimeZone {
	return configStateOf(self.authority()).timeZone(self.deviceTimeZone())
}

// The zone that the newest base's head sets, else own. A nil state has none.
func (self *ConfigState) timeZone(own *TimeZone) *TimeZone {
	if self == nil {
		return own
	}
	settings, _ := self.HeadSettings()
	set := settings.GetTimeZone()
	if set == nil {
		return own
	}
	zone, err := timezone.Load(set.GetName())
	if err != nil {
		stands := *own
		stands.Unknown = set.GetName()
		return &stands
	}
	return &TimeZone{Location: zone, Name: set.GetName(), IsNetworks: true, Since: time.UnixMilli(set.GetSetAtMs()).UTC()}
}

// This device's own zone: what its host says, else the system's.
func (self *Sidecar) deviceTimeZone() *TimeZone {
	if self.settings != nil && self.settings.DeviceTimeZone != nil {
		if name := self.settings.DeviceTimeZone(); name != "" {
			if zone, err := timezone.Load(name); err == nil {
				return &TimeZone{Location: zone, Name: name}
			}
		}
	}
	return &TimeZone{Location: timezone.DeviceLocation(), Name: timezone.Device()}
}

// The zone that this device gives a network without one, "" for none: only a host that says its own gives it.
func (self *Sidecar) timeZoneToGive() string {
	if self.settings == nil || self.settings.DeviceTimeZone == nil {
		return ""
	}
	name, ok := timezone.Resolve(self.settings.DeviceTimeZone())
	if !ok || name == "UTC" {
		return ""
	}
	return name
}

// How the network's time zone stands, for a person's settings.
type TimeZoneStatus struct {
	*TimeZone
	// This person's role changes it, from this device.
	MayChange bool
}

// The network's time zone and whether this device may change it. ErrSidecarActNoAuthority before a verified state.
func (self *Sidecar) TimeZoneStatus() (*TimeZoneStatus, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, ErrSidecarActNoAuthority
	}
	state := authority.client.State()
	if state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	identity := self.Identity()
	return &TimeZoneStatus{
		TimeZone:  state.timeZone(self.deviceTimeZone()),
		MayChange: identity != nil && authority.client.ConfirmedWriter() != nil && configServiceSettingsSigner(state, identity.SidecarId) == nil,
	}, nil
}

// Sets the network's time zone, for every device of it: a person's confirmed act (SaveServiceSettings, with its
// refusals). ErrTimeZoneUnknown, with the names that are near, for one that is no zone's. The zone that it has already
// is saved again by nobody, and keeps its time.
func (self *Sidecar) SetTimeZone(ctx context.Context, name string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	resolved, err := ParseTimeZone(name)
	if err != nil {
		return err
	}
	status, err := self.TimeZoneStatus()
	if err != nil {
		return err
	}
	if status.IsNetworks && status.Name == resolved {
		return nil
	}
	_, err = self.SaveServiceSettings(ctx, &ServiceSettingsChange{
		TimeZone: &protocol.NetworkTimeZone{Name: resolved, SetAtMs: self.clock.Now().UnixMilli()},
	}, origin)
	return err
}

// A zone's name in its own spelling. ErrTimeZoneUnknown, with the names that are near, for one that is no zone's.
func ParseTimeZone(name string) (string, error) {
	if resolved, ok := timezone.Resolve(name); ok {
		return resolved, nil
	}
	return "", timeZoneUnknown(name)
}

// Explain the rejected name and include close matches when available.
func timeZoneUnknown(name string) error {
	near := timezone.Near(name)
	if len(near) == 0 {
		return fmt.Errorf("%w: %q. A zone is named after a large city in it, such as America/Chicago or Europe/Berlin", ErrTimeZoneUnknown, HarnessSanitizeLine(name))
	}
	return fmt.Errorf("%w: %q. Did you mean %s?", ErrTimeZoneUnknown, HarnessSanitizeLine(name), strings.Join(near, " or "))
}

// Saves a zone into a head that has none. One that has a zone stays as it is.
func configGiveTimeZone(ctx context.Context, heads configServiceSettingsHeads, sign ConfigSignFunction, zone *protocol.NetworkTimeZone) error {
	_, err := configSaveServiceSettings(ctx, heads, sign, &ServiceSettingsChange{TimeZone: zone, givesTimeZone: true})
	if errors.Is(err, ErrConfigWriterNothing) {
		return nil
	}
	return err
}

// Gives the network this device's zone while it has none and this is an Owner's own device (the file header's first
// row), for the client's life. It looks at each entry of the log, and waits on a timer only while it has one to give.
func (self *SidecarConfigFollower) watchTimeZone(sidecarId Id, client *ConfigClient) {
	if self.sidecar.settings.DeviceTimeZone == nil {
		return
	}
	defaults := DefaultSidecarConfigFollowerSettings()
	delayMax, retryWait := cmp.Or(self.settings.TimeZoneDelayMax, defaults.TimeZoneDelayMax), cmp.Or(self.settings.TimeZoneRetryWait, defaults.TimeZoneRetryWait)
	entryLanded := make(chan struct{}, 1)
	defer client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		configSignal(entryLanded)
	})()
	// when this device saves its zone, zero while the network needs none from it
	var saveAt time.Time
	for client.ctx.Err() == nil {
		now := self.clock.Now()
		name, writer := "", client.ConfirmedWriter()
		if state := client.State(); writer != nil && state.needsTimeZone(sidecarId, now) {
			name = self.sidecar.timeZoneToGive()
		}
		var woken <-chan time.Time
		if name == "" {
			saveAt = time.Time{}
		} else {
			if saveAt.IsZero() {
				saveAt = now.Add(time.Duration(writer.random() * float64(delayMax)))
			}
			if !now.Before(saveAt) {
				err := configGiveTimeZone(client.ctx, writer, writer.args.Sign, &protocol.NetworkTimeZone{Name: name, SetAtMs: now.UnixMilli()})
				if err != nil && client.ctx.Err() == nil {
					self.log.Warningf("[config]%s the network's time zone was not saved: %v", client.NetworkId(), err)
				}
				// again only if the log by then has none still
				saveAt = self.clock.Now().Add(retryWait)
			}
			woken = ClockAfterAt(self.clock, saveAt)
		}
		select {
		case <-client.ctx.Done():
		case <-entryLanded:
		case <-woken:
		}
	}
}

// Whether the network has no time zone, as this device's open head says, and the sidecar is an Owner's own device, which
// may give it one.
func (self *ConfigState) needsTimeZone(sidecarId Id, now time.Time) bool {
	if self == nil || self.Base() == nil {
		return false
	}
	settings, known := self.HeadSettings()
	return known && settings.GetTimeZone() == nil && self.OwnersOwnDevice(sidecarId, now) && configServiceSettingsSigner(self, sidecarId) == nil
}

// The change's zone put into settings, false where the head has one already that the change leaves.
func (self *ServiceSettingsChange) applyTimeZone(settings *protocol.ServiceSettings) bool {
	if self.TimeZone == nil {
		return true
	}
	if self.givesTimeZone && settings.GetTimeZone() != nil {
		return false
	}
	settings.TimeZone = proto.Clone(self.TimeZone).(*protocol.NetworkTimeZone)
	return true
}

// A time at the offset in effect on that day. A test without a network uses UTC.
func (self *TimeZone) TimeText(at time.Time) string {
	return timezone.Text(at, self.location())
}

// A time that is kept as milliseconds, as every tool writes it. 0 is none.
func (self *TimeZone) MillisText(millis int64) string {
	if millis == 0 {
		return ""
	}
	return self.TimeText(time.UnixMilli(millis))
}

// The network location, with a fixed fallback for callers without a network.
func (self *TimeZone) location() *time.Location {
	if self == nil || self.Location == nil {
		return time.UTC
	}
	return self.Location
}
