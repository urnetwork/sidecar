//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
)

// The daemon's methods for the public names a person gives to ports of this computer from an app (tls_names_answer.go).
func daemonTlsNamesMethods() []*DaemonMethod {
	methods := []*DaemonMethod{}
	for _, named := range tlsNamesMethods() {
		methods = append(methods, &DaemonMethod{
			Name:    named.name,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				return named.answer(ctx, call.Sidecar, call.Params)
			},
		})
	}
	return methods
}
