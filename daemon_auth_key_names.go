//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The names of a team's auth keys through the daemon (config_auth_key_names.go; QD-1763), for an app whose Sidecar is
// ur daemon's: the names the network's encrypted config holds, and the act that files one or takes it back, for a person
// who confirmed it on this device.

package sidecar

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"slices"
)

// The methods of a remote-mode app's Team page.
const (
	DaemonMethodAuthKeyNames = "admin.auth_keys.names"
	DaemonMethodAuthKeyName  = "admin.auth_keys.name"
)

// Params that name no auth key, or a field this daemon does not know.
var errDaemonAuthKeyParams = errors.New("the params name no auth key")

// admin.auth_keys.names' params.
type DaemonAuthKeyNamesParams struct {
	Network string `json:"network,omitempty"`
}

// One auth key's name, as the network's encrypted config holds it.
type DaemonAuthKeyName struct {
	AuthKeyId Id     `json:"auth_key_id"`
	Name      string `json:"name"`
	// The Delegation that a pre-approved key's devices are let in by, in hex; absent for any other key.
	DelegationId string `json:"delegation_id,omitempty"`
}

// admin.auth_keys.names' reply, in the order of the ids: empty before the device holds a verified config.
type DaemonAuthKeyNamesReply struct {
	Names []*DaemonAuthKeyName `json:"names"`
}

// admin.auth_keys.name's params: an empty Name takes the key's name back.
type DaemonAuthKeyNameParams struct {
	Network   string `json:"network,omitempty"`
	AuthKeyId Id     `json:"auth_key_id"`
	Name      string `json:"name,omitempty"`
	// A pre-approved key's Delegation, in hex: its devices show the name too.
	DelegationId string `json:"delegation_id,omitempty"`
}

// The daemon's methods over the auth keys' names. The one that names a key is a Confirm one, so neither MCP nor a hook's
// session gives a name.
func DaemonAuthKeyNameMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodAuthKeyNames,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonDevicesParams(call, &DaemonAuthKeyNamesParams{}); err != nil {
					return nil, errDaemonAuthKeyParams
				}
				reply := &DaemonAuthKeyNamesReply{Names: []*DaemonAuthKeyName{}}
				named, _ := call.Sidecar.AuthKeysNamed()
				for authKeyId, key := range named {
					reply.Names = append(reply.Names, &DaemonAuthKeyName{AuthKeyId: authKeyId, Name: key.Name, DelegationId: hex.EncodeToString(key.DelegationId)})
				}
				slices.SortFunc(reply.Names, func(a *DaemonAuthKeyName, b *DaemonAuthKeyName) int {
					return cmp.Compare(a.AuthKeyId.String(), b.AuthKeyId.String())
				})
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodAuthKeyName,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAuthKeyNameParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil || params.AuthKeyId == (Id{}) {
					return nil, errDaemonAuthKeyParams
				}
				delegationId, err := hex.DecodeString(params.DelegationId)
				if err != nil {
					return nil, errDaemonAuthKeyParams
				}
				return nil, call.Sidecar.SetPreApprovedAuthKeyName(ctx, params.AuthKeyId, delegationId, params.Name, SidecarActConfirmed)
			},
		},
	}
}
