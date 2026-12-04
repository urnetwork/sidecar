//go:build !js && !ios && !android && !sdk_mobile_bind

// The desktop app's enrollment read (AN-29) over the daemon's same-user control socket.

package sidecar

import (
	"context"
	"errors"
)

// The enrollment read shared with the SDK's remote backend.
const DaemonMethodSidecarEnrollment = "sidecar.enrollment"

// Returns the selected network's committed enrollment to the app.
func DaemonSidecarEnrollmentMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodSidecarEnrollment,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
				return nil, errors.New("an enrollment read requires a network in a control session")
			}
			return call.Sidecar.Enrollment(), nil
		},
	}
}
