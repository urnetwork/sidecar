//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The Team pages' reads for a remote-mode app, whose own process holds no config (team_access.go, team_access_check.go;
// DESIGN-UI TM5 to TM7). Both answer what the core answers in place, as of the state they name, and change nothing.
//
//	team.access        a TeamAccess: roles with their holders, rules, devices with their addresses, waiting statements
//	team.access.check  a TeamAccessAnswer to one TeamAccessQuestion
//
// They hold people's addresses and an admin's own words, so control mode's alone, for the person at the app.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
)

const (
	DaemonMethodTeamAccess      = "team.access"
	DaemonMethodTeamAccessCheck = "team.access.check"
)

type DaemonTeamAccessParams struct {
	Network string `json:"network,omitempty"`
}

type DaemonTeamAccessCheckParams struct {
	Network  string              `json:"network,omitempty"`
	Question *TeamAccessQuestion `json:"question"`
}

// Params that say nothing this method reads.
func decodeDaemonTeamAccessParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if decoder.Decode(params) != nil {
		return ErrTeamAccessQuestion
	}
	return nil
}

// The methods, each on its call's network's Sidecar.
func DaemonTeamAccessMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodTeamAccess,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				if err := decodeDaemonTeamAccessParams(call, &DaemonTeamAccessParams{}); err != nil {
					return nil, err
				}
				return call.Sidecar.TeamAccess()
			},
		},
		{
			Name:    DaemonMethodTeamAccessCheck,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrSidecarActMode
				}
				params := &DaemonTeamAccessCheckParams{}
				if err := decodeDaemonTeamAccessParams(call, params); err != nil {
					return nil, err
				}
				return call.Sidecar.CheckTeamAccess(params.Question)
			},
		},
	}
}
