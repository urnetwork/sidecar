//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The apps' areas over the daemon's control socket: areas answers Sidecar.Areas of the call's network, so a desktop
// app attached to ur daemon tells "not open for this network yet" from "coming" as an app with its own core does. It
// reads the core's gates alone, opens no surface and carries no one's data.

package sidecar

import "context"

// The control method an app's areas come from.
const DaemonMethodAreas = "areas"

// areas' params.
type daemonAreasParams struct {
	Network string `json:"network,omitempty"`
}

// The control method, which cli/cmd_areas.go registers on ur daemon.
func DaemonAreasMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodAreas,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := decodeDaemonSocketParams(call, &daemonAreasParams{}); err != nil {
				return nil, err
			}
			if call.Sidecar == nil {
				return nil, ErrSidecarNoIdentity
			}
			return call.Sidecar.Areas(), nil
		},
	}
}
