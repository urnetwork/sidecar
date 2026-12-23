//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// ur devices name through the daemon (§7.7): the act of config_device_names.go for a person who confirmed it on this
// device, with the device named by its id or by the name the network shows for it.

package sidecar

import (
	"context"
	"fmt"
	"strings"
)

// The method of ur devices name and of a remote-mode app's NameDevice.
const DaemonMethodDevicesName = "devices.name"

// devices.name's params: an empty Name takes the device's name back.
type DaemonDevicesNameParams struct {
	Network string `json:"network,omitempty"`
	// A sidecar_id, or the name the network shows for one of its devices.
	Device string `json:"device"`
	Name   string `json:"name,omitempty"`
}

// devices.name's reply: the device, and the name the network shows for it now.
type DaemonDevicesNameReply struct {
	SidecarId Id     `json:"sidecar_id"`
	Name      string `json:"name,omitempty"`
}

// The daemon's method that names a device: a Confirm one, so neither MCP nor a hook's session gives a name.
func DaemonDeviceNameMethods() []*DaemonMethod {
	return []*DaemonMethod{{
		Name:    DaemonMethodDevicesName,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonDevicesNameParams{}
			if err := decodeDaemonDevicesParams(call, params); err != nil {
				return nil, err
			}
			sidecarId, err := daemonDeviceNamed(call.Sidecar, params.Device)
			if err != nil {
				return nil, err
			}
			name, err := call.Sidecar.SetDeviceName(ctx, sidecarId, params.Name, SidecarActConfirmed)
			if err != nil {
				return nil, err
			}
			return &DaemonDevicesNameReply{SidecarId: sidecarId, Name: name}, nil
		},
	}}
}

// The device text names: its id, or the one device the network shows by that name, whoever's it is.
func daemonDeviceNamed(running *Sidecar, text string) (Id, error) {
	if text == "" {
		return Id{}, errDaemonDevicesParams
	}
	if sidecarId, err := ParseId(text); err == nil {
		return sidecarId, nil
	}
	if authority, ok := running.authority().(SidecarClientNameAuthority); ok {
		for sidecarId, name := range authority.ClientNames() {
			if strings.EqualFold(name, text) {
				return sidecarId, nil
			}
		}
	}
	return Id{}, fmt.Errorf("%w: %s", ErrConfigDeviceNameUnknown, text)
}
