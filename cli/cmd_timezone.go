// ur timezone (CO-265): the time zone that a network's devices, agents and scripts show times in. Without a name it says
// which one that is and since when. With one it asks at the terminal and sets it for the whole network, from an Owner's or
// Admin's device; a name that is no zone's asks nothing and gets the names that are near.
//
// Scripts at a terminal ask here for the zone of their network, once a run and only for a script that shows a
// time.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/timezone"
)

const (
	urMethodTimeZoneShow = "timezone.show"
	urMethodTimeZoneSet  = "timezone.set"
)

// Expose a single command and its two daemon methods.
func init() {
	registerUrCommand(&urCommand{
		name:    "timezone",
		usage:   "  ur timezone [<name>...] [--network=<network>]",
		summary: "The time zone your network's times are shown in, or set it for all of its devices",
		run:     runUrTimeZone,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTimeZoneMethods)
}

// A request for the current zone or for a confirmed change.
type urTimeZoneParams struct {
	Network string `json:"network,omitempty"`
	// A zone's name, for timezone.set.
	Name string `json:"name,omitempty"`
}

// See sidecar.TimeZone.
type urTimeZoneReply struct {
	Name       string `json:"name,omitempty"`
	IsNetworks bool   `json:"is_networks,omitempty"`
	SinceMs    int64  `json:"since_ms,omitempty"`
	Unknown    string `json:"unknown,omitempty"`
	MayChange  bool   `json:"may_change,omitempty"`
}

// Report the effective zone even while a network is starting.
func urTimeZoneReplyOf(running *sidecar.Sidecar) *urTimeZoneReply {
	status, err := running.TimeZoneStatus()
	if err != nil {
		// a network whose settings aren't read here
		status = &sidecar.TimeZoneStatus{TimeZone: running.TimeZone()}
	}
	reply := &urTimeZoneReply{Name: status.Name, IsNetworks: status.IsNetworks, Unknown: status.Unknown, MayChange: status.MayChange}
	if !status.Since.IsZero() {
		reply.SinceMs = status.Since.UnixMilli()
	}
	return reply
}

// The zone as this process reads it, this device's own where the reply names none.
func (self *urTimeZoneReply) zone() *sidecar.TimeZone {
	zone, err := timezone.Load(self.Name)
	if err != nil {
		return &sidecar.TimeZone{Location: timezone.DeviceLocation(), Unknown: self.Unknown}
	}
	read := &sidecar.TimeZone{Location: zone, Name: self.Name, IsNetworks: self.IsNetworks, Unknown: self.Unknown}
	if self.SinceMs != 0 {
		read.Since = time.UnixMilli(self.SinceMs)
	}
	return read
}

// The read is available to scripts. Only a person can confirm a change.
func urTimeZoneMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if network, ok := target.(*urDaemonNetwork); !ok || network.daemon == nil {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodTimeZoneShow, Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return urTimeZoneReplyOf(call.Sidecar), nil
			},
		},
		{
			Name: urMethodTimeZoneSet, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTimeZoneParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if call.Sidecar.HarnessAncestor(ctx, urCallPid(call)) {
					return nil, errors.New("only a person sets the network's time zone, not an agent")
				}
				// a person confirmed it on /dev/tty, which the Confirm method holds the call to
				if err := call.Sidecar.SetTimeZone(ctx, params.Name, sidecar.SidecarActConfirmed); err != nil {
					return nil, err
				}
				return urTimeZoneReplyOf(call.Sidecar), nil
			},
		},
	}
}

// Show a zone, or validate a new one before asking for confirmation.
func runUrTimeZone(ctx context.Context, cli *urCli, options docopt.Opts) error {
	words, _ := options["<name>"].([]string)
	params := &urTimeZoneParams{Network: urOptionString(options, "--network")}
	if 0 < len(words) {
		// America/New York, without quotes
		name, err := sidecar.ParseTimeZone(strings.Join(words, " "))
		if err != nil {
			return err
		}
		params.Name = name
	}
	stands := &urTimeZoneReply{}
	if err := cli.callDaemon(ctx, urMethodTimeZoneShow, params, false, stands); err != nil {
		return err
	}
	if params.Name == "" {
		cli.printf("%s\n", urTimeZoneText(stands))
		return nil
	}
	if stands.IsNetworks && stands.Name == params.Name {
		cli.printf("%s already\n", urTimeZoneText(stands))
		return nil
	}
	if !stands.MayChange {
		return errors.New("only an Owner or Admin sets the network's time zone, on a device of their own that is online. Nothing was changed")
	}
	zone, err := timezone.Load(params.Name)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Show the times of this network in %s, on all of its devices? It is %s there now.", params.Name, cli.scriptClock().Now().In(zone).Format("15:04")))
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("not confirmed: nothing was changed")
	}
	set := &urTimeZoneReply{}
	if err := cli.callDaemon(ctx, urMethodTimeZoneSet, params, true, set); err != nil {
		return err
	}
	cli.printf("%s\n", urTimeZoneText(set))
	return nil
}

// Which zone stands, whose it is and since when.
func urTimeZoneText(reply *urTimeZoneReply) string {
	zone := reply.zone()
	text := zone.Text()
	switch {
	case zone.IsNetworks && !zone.Since.IsZero():
		text += " since " + zone.TimeText(zone.Since)
	case zone.Unknown != "":
		text += ". The network's is " + urTerminalText(zone.Unknown) + ", which this version of ur doesn't know: ur update gets a newer one"
	case !zone.IsNetworks && reply.MayChange:
		text += ". The network has none yet: ur timezone <name> sets one for all of its devices"
	case !zone.IsNetworks:
		text += ". The network has none yet, and an Owner or Admin sets one"
	}
	return text
}

// The source of the instant, independent of its display zone.
func (self *urCli) scriptClock() sidecar.Clock {
	if self.settings.ScriptClock != nil {
		return self.settings.ScriptClock
	}
	return sidecar.RealClock{}
}

// The network's current zone. A daemon without timezone.show cannot
// supply one, so the answer must identify the device fallback.
func (self *urCli) networkZone(ctx context.Context, network string) *sidecar.TimeZone {
	reply := &urTimeZoneReply{}
	if err := self.callDaemonWithin(ctx, self.settings.ScriptZoneTimeout, urMethodTimeZoneShow, &urTimeZoneParams{Network: network}, false, reply); err != nil {
		reply = &urTimeZoneReply{Name: timezone.Device()}
	}
	return reply.zone()
}

// A terminal script only looks this up if it needs to read a time.
func (self *urCli) scriptZone(ctx context.Context, network string) (*time.Location, string) {
	if self.settings.ScriptZone != nil {
		return self.settings.ScriptZone, ""
	}
	zone := self.networkZone(ctx, network)
	if zone.IsNetworks {
		return zone.Location, ""
	}
	return zone.Location, zone.Text()
}
